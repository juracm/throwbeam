// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! In-process loopback AirPlay 2 receiver (`DemoLoopbackReceiver`) for zero-hardware testing and demos.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::airplay2::audio::{
    AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO, AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
    AIRPLAY_AUDIO_FORMAT_PCM_44KHZ_16BIT_STEREO, AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO,
};
use crate::airplay2::dmap::{
    decode_dmap_listing, NowPlayingMetadata, PlaybackProgress, MIME_DMAP_TAGGED, MIME_IMAGE_JPEG,
    MIME_IMAGE_PNG, MIME_TEXT_PARAMETERS,
};
use crate::airplay2::hap::{
    derive_hap_control_keys, derive_hap_event_keys, hkdf_sha512_32, HapCodec,
};
use crate::airplay2::http::{HttpByteDecoder, HttpMessage};
use crate::airplay2::ptp::{
    pack_ntp_timing_response, unpack_ntp_time_announce, unpack_ptp_time_announce, NTP_PAYLOAD_TYPE,
    NTP_SYNC_PACKET_LEN, NTP_TIMING_PACKET_LEN, PTP_PAYLOAD_TYPE, PTP_SYNC_FIRST_SEQ_WORD,
    PTP_SYNC_PACKET_LEN, PTP_SYNC_SEQ_WORD,
};
use crate::airplay2::srp::DeviceCredential;
use crate::airplay2::tlv8::{
    decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
    TLV_SIGNATURE, TLV_STATE,
};
use crate::airplay2::video::{
    ApScreenProtocolHeader, PAYLOAD_TYPE_CODEC_DATA, PAYLOAD_TYPE_HEARTBEAT, PAYLOAD_TYPE_VIDEO,
    VIDEO_HEADER_SIZE,
};
use crate::bplist::{encode_bplist, parse_bplist, BplistValue};
use crate::discovery::{AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource};
use crate::error::CoreError;
use crate::hex::encode_hex;

/// Stable synthetic device ID advertised by [`DemoLoopbackReceiver`].
pub const DEMO_SINK_DEVICE_ID: &str = "DE:M0:00:00:00:01";
/// Stable synthetic display name advertised by [`DemoLoopbackReceiver`].
pub const DEMO_SINK_NAME: &str = "Loopback Demo Sink";
/// Stable synthetic model identifier advertised by [`DemoLoopbackReceiver`].
pub const DEMO_SINK_MODEL: &str = "ThrowBeamDemo1,1";
/// Fixed receiver PTP `ClockID` returned in Phase 1 `SETUP` so `AirPlay2Session` reaches `PtpConfirmed`.
pub const DEMO_SINK_CLOCK_ID: u64 = 0x0123_4567_89AB_CDEF;
/// Realtime lossless `streamType = 96` `AirPlayAudioFormat` bitmask advertised by [`DemoLoopbackReceiver`]:
/// `ALAC_48KHz_16Bit_Stereo | ALAC_44KHz_16Bit_Stereo | PCM_48KHz_16Bit_Stereo | PCM_44KHz_16Bit_Stereo`.
pub const DEMO_SINK_REALTIME_AUDIO_FORMATS: u64 = AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO
    | AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO
    | AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO
    | AIRPLAY_AUDIO_FORMAT_PCM_44KHZ_16BIT_STEREO;

/// Lock-free runtime counters observed on the [`DemoLoopbackReceiver`] server side.
#[derive(Debug, Default)]
pub struct DemoLoopbackStats {
    pub info_requests: AtomicU64,
    pub pair_verifies_completed: AtomicU64,
    pub feedback_heartbeats_received: AtomicU64,
    pub codec_data_received: AtomicU64,
    pub video_frames_received: AtomicU64,
    pub video_keyframes_received: AtomicU64,
    pub video_heartbeats_received: AtomicU64,
    pub video_bytes_received: AtomicU64,
    pub audio_packets_received: AtomicU64,
    pub audio_bytes_received: AtomicU64,
    pub timing_packets_received: AtomicU64,
    pub ntp_probes_completed: AtomicU64,
    pub teardowns_received: AtomicU64,
    pub negotiated_audio_sample_rate: AtomicU32,
    pub negotiated_audio_format: AtomicU64,
    pub dmap_metadata_updates: AtomicU64,
    pub artwork_updates: AtomicU64,
    pub artwork_bytes_received: AtomicU64,
    pub progress_updates: AtomicU64,
}

/// Serializable point-in-time snapshot of [`DemoLoopbackStats`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemoLoopbackStatsSnapshot {
    pub info_requests: u64,
    pub pair_verifies_completed: u64,
    pub feedback_heartbeats_received: u64,
    pub codec_data_received: u64,
    pub video_frames_received: u64,
    pub video_keyframes_received: u64,
    pub video_heartbeats_received: u64,
    pub video_bytes_received: u64,
    pub audio_packets_received: u64,
    pub audio_bytes_received: u64,
    pub timing_packets_received: u64,
    #[serde(default)]
    pub ntp_probes_completed: u64,
    pub teardowns_received: u64,
    pub negotiated_audio_sample_rate: u32,
    pub negotiated_audio_format: u64,
    #[serde(default)]
    pub dmap_metadata_updates: u64,
    #[serde(default)]
    pub artwork_updates: u64,
    #[serde(default)]
    pub artwork_bytes_received: u64,
    #[serde(default)]
    pub progress_updates: u64,
}

impl DemoLoopbackStats {
    pub fn snapshot(&self) -> DemoLoopbackStatsSnapshot {
        DemoLoopbackStatsSnapshot {
            info_requests: self.info_requests.load(Ordering::Relaxed),
            pair_verifies_completed: self.pair_verifies_completed.load(Ordering::Relaxed),
            feedback_heartbeats_received: self.feedback_heartbeats_received.load(Ordering::Relaxed),
            codec_data_received: self.codec_data_received.load(Ordering::Relaxed),
            video_frames_received: self.video_frames_received.load(Ordering::Relaxed),
            video_keyframes_received: self.video_keyframes_received.load(Ordering::Relaxed),
            video_heartbeats_received: self.video_heartbeats_received.load(Ordering::Relaxed),
            video_bytes_received: self.video_bytes_received.load(Ordering::Relaxed),
            audio_packets_received: self.audio_packets_received.load(Ordering::Relaxed),
            audio_bytes_received: self.audio_bytes_received.load(Ordering::Relaxed),
            timing_packets_received: self.timing_packets_received.load(Ordering::Relaxed),
            ntp_probes_completed: self.ntp_probes_completed.load(Ordering::Relaxed),
            teardowns_received: self.teardowns_received.load(Ordering::Relaxed),
            negotiated_audio_sample_rate: self.negotiated_audio_sample_rate.load(Ordering::Relaxed),
            negotiated_audio_format: self.negotiated_audio_format.load(Ordering::Relaxed),
            dmap_metadata_updates: self.dmap_metadata_updates.load(Ordering::Relaxed),
            artwork_updates: self.artwork_updates.load(Ordering::Relaxed),
            artwork_bytes_received: self.artwork_bytes_received.load(Ordering::Relaxed),
            progress_updates: self.progress_updates.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Default)]
struct DemoMetadataStore {
    latest_metadata: Option<NowPlayingMetadata>,
    latest_artwork: Option<(String, Vec<u8>)>,
    latest_progress: Option<PlaybackProgress>,
}

struct DemoSharedState {
    server_signing_key: SigningKey,
    client_verifying_key: VerifyingKey,
    client_uuid: String,
    boot_instant: Instant,
    event_port: u16,
    video_port: u16,
    audio_data_port: u16,
    audio_control_port: u16,
    ntp_timing_port: u16,
    stats: Arc<DemoLoopbackStats>,
    metadata_store: Arc<Mutex<DemoMetadataStore>>,
    /// Published once Pair-Verify completes so Event/Video listeners can derive session keys.
    session_crypto_tx: watch::Sender<Option<DemoSessionCrypto>>,
    session_crypto_rx: watch::Receiver<Option<DemoSessionCrypto>>,
    /// Published once Phase 3 Video SETUP reveals `streamConnectionID`.
    video_conn_tx: watch::Sender<Option<u64>>,
    video_conn_rx: watch::Receiver<Option<u64>>,
    /// Published once Phase 1 `"NTP"` SETUP reveals the sender's `"timingPort"`.
    client_timing_port_tx: watch::Sender<Option<u16>>,
}

#[derive(Clone)]
struct DemoSessionCrypto {
    shared_secret: [u8; 32],
}

/// Hardware-free in-process localhost AirPlay 2 receiver (`--demo-sink`).
///
/// Accepts real HomeKit HAP `Pair-Verify` (`V1`–`V4`), HAP-encrypted RTSP Phases 1–3,
/// `POST /feedback` bplist heartbeats, `SET_PARAMETER` DMAP metadata/artwork/progress updates,
/// `streamType = 110` `HapDataStreamChaCha` video frames, `streamType = 96` ALAC/RED audio
/// datagrams, NTP `0xD2`/`0xD3`/`0xD4` and PTP `0xD7` `TimeAnnounce` packets, and Dual
/// `TEARDOWN`, then discards media payloads cleanly so reviewers without an Apple TV 4K can run
/// the complete PipeWire + VA-API + `throwbeam-core` pipeline end-to-end.
pub struct DemoLoopbackReceiver {
    control_addr: SocketAddr,
    ntp_timing_port: u16,
    device: DiscoveredDevice,
    credential: DeviceCredential,
    stats: Arc<DemoLoopbackStats>,
    metadata_store: Arc<Mutex<DemoMetadataStore>>,
    shutdown: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl DemoLoopbackReceiver {
    /// Starts a fresh localhost `DemoLoopbackReceiver` bound to ephemeral `127.0.0.1:0` ports.
    pub async fn start() -> Result<Self, CoreError> {
        let mut srv_seed = [0u8; 32];
        let mut cli_seed = [0u8; 32];
        getrandom::getrandom(&mut srv_seed)
            .map_err(|e| CoreError::Crypto(format!("demo sink server keygen failed: {e}")))?;
        getrandom::getrandom(&mut cli_seed)
            .map_err(|e| CoreError::Crypto(format!("demo sink client keygen failed: {e}")))?;

        let server_signing_key = SigningKey::from_bytes(&srv_seed);
        let server_verifying_key = server_signing_key.verifying_key();
        let client_signing_key = SigningKey::from_bytes(&cli_seed);
        let client_verifying_key = client_signing_key.verifying_key();
        let client_uuid = "11111111-2222-4333-8444-555555555555".to_string();

        let control_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let event_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let video_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let audio_data_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let audio_control_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let ntp_probe_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;

        let control_addr = control_listener.local_addr()?;
        let event_port = event_listener.local_addr()?.port();
        let video_port = video_listener.local_addr()?.port();
        let audio_data_port = audio_data_udp.local_addr()?.port();
        let audio_control_port = audio_control_udp.local_addr()?.port();
        let ntp_timing_port = ntp_probe_udp.local_addr()?.port();

        let stats = Arc::new(DemoLoopbackStats::default());
        let metadata_store = Arc::new(Mutex::new(DemoMetadataStore::default()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (session_crypto_tx, session_crypto_rx) = watch::channel(None);
        let (video_conn_tx, video_conn_rx) = watch::channel(None);
        let (client_timing_port_tx, client_timing_port_rx) = watch::channel(None);

        let shared = Arc::new(DemoSharedState {
            server_signing_key,
            client_verifying_key,
            client_uuid: client_uuid.clone(),
            boot_instant: Instant::now(),
            event_port,
            video_port,
            audio_data_port,
            audio_control_port,
            ntp_timing_port,
            stats: Arc::clone(&stats),
            metadata_store: Arc::clone(&metadata_store),
            session_crypto_tx,
            session_crypto_rx,
            video_conn_tx,
            video_conn_rx,
            client_timing_port_tx,
        });

        let tasks = vec![
            tokio::spawn(run_control_listener(
                control_listener,
                Arc::clone(&shared),
                shutdown_rx.clone(),
            )),
            tokio::spawn(run_event_listener(
                event_listener,
                Arc::clone(&shared),
                shutdown_rx.clone(),
            )),
            tokio::spawn(run_video_listener(
                video_listener,
                Arc::clone(&shared),
                shutdown_rx.clone(),
            )),
            tokio::spawn(run_audio_data_loop(
                audio_data_udp,
                Arc::clone(&stats),
                shutdown_rx.clone(),
            )),
            tokio::spawn(run_audio_control_loop(
                audio_control_udp,
                Arc::clone(&stats),
                shutdown_rx.clone(),
            )),
            tokio::spawn(run_ntp_probe_loop(
                ntp_probe_udp,
                client_timing_port_rx,
                Arc::clone(&stats),
                shutdown_rx,
            )),
        ];

        let features = AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5);
        let device = DiscoveredDevice {
            id: DEMO_SINK_DEVICE_ID.to_string(),
            name: DEMO_SINK_NAME.to_string(),
            host_name: "throwbeam-demo.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: control_addr.port(),
            model: DEMO_SINK_MODEL.to_string(),
            source_version: Some("320.20".to_string()),
            features,
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: Some(encode_hex(server_verifying_key.as_bytes())),
            pairing_id: None,
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: DEMO_SINK_REALTIME_AUDIO_FORMATS,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let credential = DeviceCredential {
            device_id: DEMO_SINK_DEVICE_ID.to_string(),
            device_name: DEMO_SINK_NAME.to_string(),
            client_uuid,
            client_ltsk_hex: encode_hex(&cli_seed),
            client_ltpk_hex: encode_hex(client_verifying_key.as_bytes()),
            device_ltpk_hex: encode_hex(server_verifying_key.as_bytes()),
            paired_at_unix: 0,
        };

        Ok(Self {
            control_addr,
            ntp_timing_port,
            device,
            credential,
            stats,
            metadata_store,
            shutdown,
            shutdown_tx,
            tasks,
        })
    }

    /// Returns the most recently received DMAP/DAAP Now-Playing metadata, if any.
    pub fn latest_metadata(&self) -> Option<NowPlayingMetadata> {
        self.metadata_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_metadata
            .clone()
    }

    /// Returns the most recently received album artwork `(mime_type, bytes)`, if any.
    pub fn latest_artwork(&self) -> Option<(String, Vec<u8>)> {
        self.metadata_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_artwork
            .clone()
    }

    /// Returns the most recently received playback progress update, if any.
    pub fn latest_progress(&self) -> Option<PlaybackProgress> {
        self.metadata_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_progress
    }

    /// Returns the localhost TCP `SocketAddr` for RTSP/HTTP control connections.
    pub fn control_addr(&self) -> SocketAddr {
        self.control_addr
    }

    /// Returns the bound localhost UDP `"timingPort"` advertised in Phase 1 NTP `SETUP` `200 OK`.
    pub fn ntp_timing_port(&self) -> u16 {
        self.ntp_timing_port
    }

    /// Returns the [`DiscoveredDevice`] descriptor targeting this loopback receiver.
    pub fn discovered_device(&self) -> DiscoveredDevice {
        self.device.clone()
    }

    /// Returns the ephemeral pre-paired [`DeviceCredential`] matching this receiver instance.
    pub fn paired_credential(&self) -> DeviceCredential {
        self.credential.clone()
    }

    /// Returns a shared handle to the server-side loopback telemetry counters.
    pub fn stats(&self) -> &Arc<DemoLoopbackStats> {
        &self.stats
    }

    /// Gracefully shuts down all loopback listener tasks, propagating any assertion panics
    /// from spawned background protocol-verification loops.
    pub async fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            if let Err(join_err) = task.await {
                if join_err.is_panic() {
                    std::panic::resume_unwind(join_err.into_panic());
                }
            }
        }
    }
}

impl Drop for DemoLoopbackReceiver {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn run_control_listener(
    listener: TcpListener,
    shared: Arc<DemoSharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((stream, _)) = res else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let s = Arc::clone(&shared);
                let rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    let _ = handle_control_connection(stream, s, rx).await;
                });
            }
        }
    }
}

async fn handle_control_connection(
    mut stream: TcpStream,
    shared: Arc<DemoSharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let mut decoder = HttpByteDecoder::new();
    let mut hap: Option<HapCodec> = None;
    let mut pending_verify: Option<PendingVerifyState> = None;
    let mut buf = [0u8; 8192];

    loop {
        let n = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            r = stream.read(&mut buf) => match r {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(_) => return Ok(()),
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
                        let resp = build_demo_info_response(&shared.server_signing_key);
                        stream.write_all(&resp).await?;
                    }
                    ("POST", "/pair-verify") => {
                        let (resp, upgrade) =
                            handle_pair_verify_step(&msg, &shared, &mut pending_verify)?;
                        stream.write_all(&resp).await?;
                        if let Some((shared_secret, srv_codec)) = upgrade {
                            shared
                                .stats
                                .pair_verifies_completed
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = shared
                                .session_crypto_tx
                                .send(Some(DemoSessionCrypto { shared_secret }));
                            let trailing = decoder.take_remaining();
                            let mut codec = srv_codec;
                            if !trailing.is_empty() {
                                codec.feed_ciphertext(&trailing);
                                while let Some(pt) = codec.poll_plaintext()? {
                                    decoder.feed(&pt);
                                }
                            }
                            hap = Some(codec);
                        }
                    }
                    _ => {
                        let resp = build_rtsp_200(cseq_from(&msg), &[], None);
                        stream.write_all(&resp).await?;
                    }
                }
            } else {
                let response_plain = handle_encrypted_rtsp(&msg, &shared).await?;
                if let Some(codec) = hap.as_mut() {
                    let wire = codec.encrypt_bytes(&response_plain)?;
                    stream.write_all(&wire).await?;
                }
            }
        }
    }
}

struct PendingVerifyState {
    shared_secret: [u8; 32],
    verify_key: [u8; 32],
    client_pub: [u8; 32],
    server_pub: [u8; 32],
}

type VerifyUpgradeResult = (Vec<u8>, Option<([u8; 32], HapCodec)>);

fn handle_pair_verify_step(
    msg: &HttpMessage,
    shared: &DemoSharedState,
    pending: &mut Option<PendingVerifyState>,
) -> Result<VerifyUpgradeResult, CoreError> {
    let tlv = decode_tlv8(&msg.body)?;
    let state = tlv
        .get(&TLV_STATE)
        .and_then(|v| v.first().copied())
        .unwrap_or(0);

    match state {
        1 => {
            let client_pub_vec = tlv.get(&TLV_PUBLIC_KEY).ok_or_else(|| {
                CoreError::PairingFailed("demo sink V1 missing client X25519 key".to_string())
            })?;
            if client_pub_vec.len() != 32 {
                return Err(CoreError::PairingFailed(
                    "demo sink V1 invalid client X25519 key length".to_string(),
                ));
            }
            let mut client_pub = [0u8; 32];
            client_pub.copy_from_slice(client_pub_vec);

            let mut srv_ephemeral = [0u8; 32];
            getrandom::getrandom(&mut srv_ephemeral)
                .map_err(|e| CoreError::Crypto(format!("demo sink V2 rng failed: {e}")))?;
            let server_secret = StaticSecret::from(srv_ephemeral);
            let server_pub = PublicKey::from(&server_secret).to_bytes();

            let shared_secret = server_secret
                .diffie_hellman(&PublicKey::from(client_pub))
                .to_bytes();

            let verify_key = hkdf_sha512_32(
                &shared_secret,
                b"Pair-Verify-Encrypt-Salt",
                b"Pair-Verify-Encrypt-Info",
            )?;

            let mut sig_msg = Vec::with_capacity(32 + DEMO_SINK_DEVICE_ID.len() + 32);
            sig_msg.extend_from_slice(&server_pub);
            sig_msg.extend_from_slice(DEMO_SINK_DEVICE_ID.as_bytes());
            sig_msg.extend_from_slice(&client_pub);
            let sig = shared.server_signing_key.sign(&sig_msg);

            let sub_tlv = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, DEMO_SINK_DEVICE_ID.as_bytes().to_vec()),
                TlvItem::new(TLV_SIGNATURE, sig.to_bytes().to_vec()),
            ]);

            let aead = ChaCha20Poly1305::new(Key::from_slice(&verify_key));
            let v2_nonce = *b"\x00\x00\x00\x00PV-Msg02";
            let v2_enc = aead
                .encrypt(
                    Nonce::from_slice(&v2_nonce),
                    Payload {
                        msg: &sub_tlv,
                        aad: &[],
                    },
                )
                .map_err(|_| CoreError::Crypto("demo sink V2 encrypt failed".to_string()))?;

            let v2_body = encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 2),
                TlvItem::new(TLV_PUBLIC_KEY, server_pub.to_vec()),
                TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
            ]);

            *pending = Some(PendingVerifyState {
                shared_secret,
                verify_key,
                client_pub,
                server_pub,
            });
            Ok((build_http_tlv_200(&v2_body), None))
        }
        3 => {
            let st = pending.take().ok_or_else(|| {
                CoreError::PairingFailed("demo sink V3 without prior V1".to_string())
            })?;
            let v3_enc = tlv.get(&TLV_ENCRYPTED_DATA).ok_or_else(|| {
                CoreError::PairingFailed("demo sink V3 missing encrypted data".to_string())
            })?;
            let aead = ChaCha20Poly1305::new(Key::from_slice(&st.verify_key));
            let v3_nonce = *b"\x00\x00\x00\x00PV-Msg03";
            let v3_plain = aead
                .decrypt(
                    Nonce::from_slice(&v3_nonce),
                    Payload {
                        msg: v3_enc,
                        aad: &[],
                    },
                )
                .map_err(|_| CoreError::PairingFailed("demo sink V3 decrypt failed".to_string()))?;

            let sub = decode_tlv8(&v3_plain)?;
            let cid = sub.get(&TLV_IDENTIFIER).ok_or_else(|| {
                CoreError::PairingFailed("demo sink V3 missing identifier".to_string())
            })?;
            let sig_bytes = sub.get(&TLV_SIGNATURE).ok_or_else(|| {
                CoreError::PairingFailed("demo sink V3 missing signature".to_string())
            })?;
            if cid != shared.client_uuid.as_bytes() || sig_bytes.len() != 64 {
                return Err(CoreError::PairingFailed(
                    "demo sink V3 client identity mismatch".to_string(),
                ));
            }
            let mut sig_arr = [0u8; 64];
            sig_arr.copy_from_slice(sig_bytes);
            let client_sig = Signature::from_bytes(&sig_arr);
            let mut verify_msg = Vec::with_capacity(32 + cid.len() + 32);
            verify_msg.extend_from_slice(&st.client_pub);
            verify_msg.extend_from_slice(cid);
            verify_msg.extend_from_slice(&st.server_pub);
            shared
                .client_verifying_key
                .verify_strict(&verify_msg, &client_sig)
                .map_err(|e| {
                    CoreError::PairingFailed(format!("demo sink V3 signature invalid: {e}"))
                })?;

            // Client writes with `client_write_key`, reads with `client_read_key`; server swaps them.
            let (client_write_key, client_read_key) = derive_hap_control_keys(&st.shared_secret)?;
            let server_codec = HapCodec::new(&client_read_key, &client_write_key);

            let v4_body = encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]);
            Ok((
                build_http_tlv_200(&v4_body),
                Some((st.shared_secret, server_codec)),
            ))
        }
        other => Err(CoreError::PairingFailed(format!(
            "demo sink unexpected Pair-Verify state {other}"
        ))),
    }
}

async fn handle_encrypted_rtsp(
    msg: &HttpMessage,
    shared: &DemoSharedState,
) -> Result<Vec<u8>, CoreError> {
    let method = msg.method.as_deref().unwrap_or("");
    let uri = msg.uri.as_deref().unwrap_or("");
    let cseq = cseq_from(msg);
    let now_ms = 1_000_000u64.saturating_add(shared.boot_instant.elapsed().as_millis() as u64);
    let recv_ts = now_ms.to_string();

    match method {
        "OPTIONS" | "RECORD" => Ok(build_rtsp_200(
            cseq,
            &[
                ("X-Apple-RequestReceivedTimestamp", &recv_ts),
                ("X-Apple-ProcessingTime", "0"),
            ],
            None,
        )),
        "SET_PARAMETER" => {
            let ct = msg
                .header("content-type")
                .map(|s| s.split(';').next().unwrap_or(s).trim().to_ascii_lowercase())
                .unwrap_or_default();
            if ct == MIME_DMAP_TAGGED {
                if let Ok(meta) = decode_dmap_listing(&msg.body) {
                    shared
                        .stats
                        .dmap_metadata_updates
                        .fetch_add(1, Ordering::Relaxed);
                    let mut store = shared
                        .metadata_store
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    store.latest_metadata = Some(meta);
                }
            } else if ct == MIME_IMAGE_PNG || ct == MIME_IMAGE_JPEG {
                shared.stats.artwork_updates.fetch_add(1, Ordering::Relaxed);
                shared
                    .stats
                    .artwork_bytes_received
                    .fetch_add(msg.body.len() as u64, Ordering::Relaxed);
                let mut store = shared
                    .metadata_store
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                store.latest_artwork = Some((ct, msg.body.clone()));
            } else if ct == MIME_TEXT_PARAMETERS {
                if let Ok(text) = std::str::from_utf8(&msg.body) {
                    if let Ok(progress) = PlaybackProgress::parse_parameter(text) {
                        shared
                            .stats
                            .progress_updates
                            .fetch_add(1, Ordering::Relaxed);
                        let mut store = shared
                            .metadata_store
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        store.latest_progress = Some(progress);
                    }
                }
            }
            Ok(build_rtsp_200(
                cseq,
                &[
                    ("X-Apple-RequestReceivedTimestamp", &recv_ts),
                    ("X-Apple-ProcessingTime", "0"),
                ],
                None,
            ))
        }
        "GET" if uri == "/info" => {
            shared.stats.info_requests.fetch_add(1, Ordering::Relaxed);
            Ok(build_demo_info_response(&shared.server_signing_key))
        }
        "POST" if uri == "/feedback" => {
            shared
                .stats
                .feedback_heartbeats_received
                .fetch_add(1, Ordering::Relaxed);
            Ok(build_rtsp_200(
                cseq,
                &[
                    ("X-Apple-RequestReceivedTimestamp", &recv_ts),
                    ("X-Apple-ProcessingTime", "0"),
                ],
                None,
            ))
        }
        "TEARDOWN" => {
            let _ = shared.client_timing_port_tx.send(None);
            shared
                .stats
                .teardowns_received
                .fetch_add(1, Ordering::Relaxed);
            Ok(build_rtsp_200(cseq, &[], None))
        }
        "SETUP" => {
            let parsed = if msg.body.is_empty() {
                BplistValue::Dict(BTreeMap::new())
            } else {
                parse_bplist(&msg.body)?
            };

            let stream_type = parsed
                .as_dict()
                .and_then(|d| d.get("streams"))
                .and_then(BplistValue::as_array)
                .and_then(|arr| arr.first())
                .and_then(BplistValue::as_dict)
                .and_then(|s| s.get("type"))
                .and_then(BplistValue::as_u64);

            match stream_type {
                None => {
                    // Phase 1 Control + Timing SETUP
                    let root_in = parsed.as_dict();
                    let timing_proto = root_in
                        .and_then(|d| d.get("timingProtocol"))
                        .and_then(BplistValue::as_str)
                        .unwrap_or("PTP");

                    if timing_proto == "NTP" {
                        let has_ptp_peer_leak = root_in.is_some_and(|d| {
                            d.contains_key("timingPeerInfo") || d.contains_key("timingPeerList")
                        });
                        let client_timing_port = root_in
                            .and_then(|d| d.get("timingPort"))
                            .and_then(BplistValue::as_u64)
                            .unwrap_or(0) as u16;
                        if has_ptp_peer_leak || client_timing_port == 0 {
                            return Ok(format!(
                                "RTSP/1.0 400 Bad Request\r\nCSeq: {cseq}\r\nServer: AirTunes/320.20\r\nContent-Length: 0\r\n\r\n"
                            )
                            .into_bytes());
                        }

                        // Exercise real Phase 1 `0xD2 -> 0xD3` NTP timing probe BEFORE replying
                        // `200 OK` on `ControlTcp`, from an ephemeral UDP source port distinct
                        // from `audioControlPort` (matching tvOS AirTunes behavior).
                        let probe_ok = probe_ntp_timing_once(client_timing_port).await;
                        if !probe_ok {
                            return Ok(format!(
                                "RTSP/1.0 500 Internal Server Error\r\nCSeq: {cseq}\r\nServer: AirTunes/320.20\r\nContent-Length: 0\r\n\r\n"
                            )
                            .into_bytes());
                        }
                        shared
                            .stats
                            .ntp_probes_completed
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = shared.client_timing_port_tx.send(Some(client_timing_port));

                        let mut root = BTreeMap::new();
                        root.insert(
                            "eventPort".to_string(),
                            BplistValue::UInt(u64::from(shared.event_port)),
                        );
                        root.insert(
                            "timingPort".to_string(),
                            BplistValue::UInt(u64::from(shared.ntp_timing_port)),
                        );
                        root.insert("skipRecord".to_string(), BplistValue::Bool(false));
                        return Ok(build_rtsp_200(
                            cseq,
                            &[
                                ("X-Apple-RequestReceivedTimestamp", &recv_ts),
                                ("X-Apple-ProcessingTime", "1"),
                            ],
                            Some(&BplistValue::Dict(root)),
                        ));
                    }

                    let mut peer = BTreeMap::new();
                    peer.insert("ClockID".to_string(), BplistValue::UInt(DEMO_SINK_CLOCK_ID));
                    peer.insert(
                        "ID".to_string(),
                        BplistValue::String(DEMO_SINK_DEVICE_ID.to_string()),
                    );

                    let mut root = BTreeMap::new();
                    root.insert(
                        "eventPort".to_string(),
                        BplistValue::UInt(u64::from(shared.event_port)),
                    );
                    root.insert("skipRecord".to_string(), BplistValue::Bool(false));
                    root.insert(
                        "timingPeerInfo".to_string(),
                        BplistValue::Dict(peer.clone()),
                    );
                    root.insert(
                        "timingPeerList".to_string(),
                        BplistValue::Array(vec![BplistValue::Dict(peer)]),
                    );
                    Ok(build_rtsp_200(
                        cseq,
                        &[
                            ("X-Apple-RequestReceivedTimestamp", &recv_ts),
                            ("X-Apple-ProcessingTime", "1"),
                        ],
                        Some(&BplistValue::Dict(root)),
                    ))
                }
                Some(96) => {
                    // Phase 2 Audio SETUP — accept both 48,000 Hz (ALAC 0x100000 / LPCM 0x8000)
                    // and 44,100 Hz (ALAC 0x40000 / LPCM 0x800) lossless realtime encodings.
                    let stream_dict = parsed
                        .as_dict()
                        .and_then(|d| d.get("streams"))
                        .and_then(BplistValue::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(BplistValue::as_dict);
                    let ct = stream_dict
                        .and_then(|s| s.get("ct"))
                        .and_then(BplistValue::as_u64)
                        .unwrap_or(2);
                    let sr = stream_dict
                        .and_then(|s| s.get("sr"))
                        .and_then(BplistValue::as_u64)
                        .unwrap_or(44_100);
                    let audio_fmt = stream_dict
                        .and_then(|s| s.get("audioFormat"))
                        .and_then(BplistValue::as_u64)
                        .unwrap_or(AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO);

                    let valid_combo = matches!(
                        (ct, sr, audio_fmt),
                        (2, 48_000, AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO)
                            | (1, 48_000, AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO)
                            | (2, 44_100, AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO)
                            | (1, 44_100, AIRPLAY_AUDIO_FORMAT_PCM_44KHZ_16BIT_STEREO)
                    );
                    if !valid_combo {
                        return Ok(format!(
                            "RTSP/1.0 400 Bad Request\r\nCSeq: {cseq}\r\nServer: AirTunes/320.20\r\nContent-Length: 0\r\n\r\n"
                        )
                        .into_bytes());
                    }
                    shared
                        .stats
                        .negotiated_audio_sample_rate
                        .store(sr as u32, Ordering::Relaxed);
                    shared
                        .stats
                        .negotiated_audio_format
                        .store(audio_fmt, Ordering::Relaxed);

                    let mut st = BTreeMap::new();
                    st.insert("type".to_string(), BplistValue::UInt(96));
                    st.insert(
                        "dataPort".to_string(),
                        BplistValue::UInt(u64::from(shared.audio_data_port)),
                    );
                    st.insert(
                        "controlPort".to_string(),
                        BplistValue::UInt(u64::from(shared.audio_control_port)),
                    );

                    let mut root = BTreeMap::new();
                    root.insert(
                        "streams".to_string(),
                        BplistValue::Array(vec![BplistValue::Dict(st)]),
                    );
                    Ok(build_rtsp_200(
                        cseq,
                        &[
                            ("X-Apple-RequestReceivedTimestamp", &recv_ts),
                            ("X-Apple-ProcessingTime", "1"),
                        ],
                        Some(&BplistValue::Dict(root)),
                    ))
                }
                Some(110) => {
                    // Phase 3 Video SETUP — extract client's streamConnectionID
                    let conn_id = parsed
                        .as_dict()
                        .and_then(|d| d.get("streams"))
                        .and_then(BplistValue::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(BplistValue::as_dict)
                        .and_then(|s| s.get("streamConnectionID"))
                        .and_then(BplistValue::as_u64)
                        .unwrap_or(1);
                    let _ = shared.video_conn_tx.send(Some(conn_id));

                    let mut st = BTreeMap::new();
                    st.insert("type".to_string(), BplistValue::UInt(110));
                    st.insert(
                        "dataPort".to_string(),
                        BplistValue::UInt(u64::from(shared.video_port)),
                    );
                    st.insert("streamConnectionID".to_string(), BplistValue::UInt(conn_id));

                    let mut root = BTreeMap::new();
                    root.insert(
                        "streams".to_string(),
                        BplistValue::Array(vec![BplistValue::Dict(st)]),
                    );
                    Ok(build_rtsp_200(
                        cseq,
                        &[
                            ("X-Apple-RequestReceivedTimestamp", &recv_ts),
                            ("X-Apple-ProcessingTime", "1"),
                        ],
                        Some(&BplistValue::Dict(root)),
                    ))
                }
                Some(_) => Ok(build_rtsp_200(cseq, &[], None)),
            }
        }
        _ => Ok(build_rtsp_200(cseq, &[], None)),
    }
}

async fn run_event_listener(
    listener: TcpListener,
    shared: Arc<DemoSharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((mut stream, _)) = res else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let mut rx = shutdown_rx.clone();
                let crypto = shared.session_crypto_rx.borrow().clone();
                tokio::spawn(async move {
                    let mut hap = crypto.and_then(|c| {
                        let (cli_w, cli_r) = derive_hap_event_keys(&c.shared_secret).ok()?;
                        Some(HapCodec::new(&cli_r, &cli_w))
                    });
                    let mut buf = [0u8; 2048];
                    loop {
                        tokio::select! {
                            _ = rx.changed() => {
                                if *rx.borrow() {
                                    break;
                                }
                            }
                            r = stream.read(&mut buf) => match r {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if let Some(codec) = hap.as_mut() {
                                        codec.feed_ciphertext(&buf[..n]);
                                        while let Ok(Some(_)) = codec.poll_plaintext() {}
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}

async fn run_video_listener(
    listener: TcpListener,
    shared: Arc<DemoSharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((stream, _)) = res else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let s = Arc::clone(&shared);
                let rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    handle_video_connection(stream, s, rx).await;
                });
            }
        }
    }
}

async fn handle_video_connection(
    mut stream: TcpStream,
    shared: Arc<DemoSharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let crypto = shared.session_crypto_rx.borrow().clone();
    let conn_id = *shared.video_conn_rx.borrow();
    let mut aead_opt = match (crypto, conn_id) {
        (Some(c), Some(id)) => {
            let salt = format!("DataStream-Salt{id}");
            hkdf_sha512_32(
                &c.shared_secret,
                salt.as_bytes(),
                b"DataStream-Output-Encryption-Key",
            )
            .ok()
            .map(|k| ChaCha20Poly1305::new(Key::from_slice(&k)))
        }
        _ => None,
    };

    let mut frame_nonce: u64 = 0;
    let mut hdr_buf = [0u8; VIDEO_HEADER_SIZE];
    let mut payload_buf = Vec::new();

    loop {
        let read_hdr = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            r = stream.read_exact(&mut hdr_buf) => r,
        };
        if read_hdr.is_err() {
            break;
        }

        let Ok(hdr) = ApScreenProtocolHeader::unpack(&hdr_buf) else {
            break;
        };
        // Enforce boot-relative / receiver-uptime Q32.32 domain (`bit 63 == 0`): tvOS does NOT
        // subtract the RFC 5905 1900-epoch offset (`2_208_988_800`) from `streamType = 110`
        // `ApScreenProtocolHeader.network_time`.
        if (hdr.network_time >> 63) != 0 {
            break;
        }

        let payload_len = hdr.payload_size as usize;
        if payload_buf.len() < payload_len {
            payload_buf.resize(payload_len, 0);
        }
        if payload_len > 0 {
            let read_body = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                r = stream.read_exact(&mut payload_buf[..payload_len]) => r,
            };
            if read_body.is_err() {
                break;
            }
        }

        match hdr.payload_type {
            PAYLOAD_TYPE_CODEC_DATA => {
                shared
                    .stats
                    .codec_data_received
                    .fetch_add(1, Ordering::Relaxed);
                shared
                    .stats
                    .video_bytes_received
                    .fetch_add((VIDEO_HEADER_SIZE + payload_len) as u64, Ordering::Relaxed);
            }
            PAYLOAD_TYPE_HEARTBEAT => {
                shared
                    .stats
                    .video_heartbeats_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            PAYLOAD_TYPE_VIDEO => {
                if let Some(aead) = aead_opt.as_mut() {
                    let mut nonce = [0u8; 12];
                    nonce[4..12].copy_from_slice(&frame_nonce.to_le_bytes());
                    frame_nonce = frame_nonce.wrapping_add(1);
                    let _ = aead.decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &payload_buf[..payload_len],
                            aad: &hdr_buf,
                        },
                    );
                }
                shared
                    .stats
                    .video_frames_received
                    .fetch_add(1, Ordering::Relaxed);
                if hdr.frame_flags == crate::airplay2::video::FRAME_FLAG_IDR {
                    shared
                        .stats
                        .video_keyframes_received
                        .fetch_add(1, Ordering::Relaxed);
                }
                shared
                    .stats
                    .video_bytes_received
                    .fetch_add((VIDEO_HEADER_SIZE + payload_len) as u64, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

async fn run_audio_data_loop(
    socket: UdpSocket,
    stats: Arc<DemoLoopbackStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = socket.recv_from(&mut buf) => match res {
                Ok((n, _)) => {
                    stats.audio_packets_received.fetch_add(1, Ordering::Relaxed);
                    stats.audio_bytes_received.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(_) => break,
            }
        }
    }
}

async fn run_audio_control_loop(
    socket: UdpSocket,
    stats: Arc<DemoLoopbackStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = [0u8; 2048];
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = socket.recv_from(&mut buf) => match res {
                Ok((n, _)) => {
                    if n >= 2 {
                        match buf[1] {
                            NTP_PAYLOAD_TYPE => {
                                assert!(
                                    n >= NTP_SYNC_PACKET_LEN,
                                    "DemoLoopbackReceiver received truncated 0xD4 TimeAnnounce ({n} < {NTP_SYNC_PACKET_LEN})"
                                );
                                if let Ok(pkt) = unpack_ntp_time_announce(&buf[..n]) {
                                    let expected_seq = if pkt.is_first {
                                        PTP_SYNC_FIRST_SEQ_WORD
                                    } else {
                                        PTP_SYNC_SEQ_WORD
                                    };
                                    let lead = pkt.next_rtp.wrapping_sub(pkt.playhead_rtp);
                                    assert!(
                                        lead > 0 && (lead as i32) > 0,
                                        "DemoLoopbackReceiver received 0xD4 TimeAnnounce with non-positive lead: playhead={}, next={}, lead_i32={}",
                                        pkt.playhead_rtp,
                                        pkt.next_rtp,
                                        lead as i32
                                    );
                                    assert_eq!(
                                        pkt.sequence, expected_seq,
                                        "DemoLoopbackReceiver received 0xD4 TimeAnnounce with invalid seq word 0x{:04x}",
                                        pkt.sequence
                                    );
                                    stats.timing_packets_received.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            PTP_PAYLOAD_TYPE => {
                                assert!(
                                    n >= PTP_SYNC_PACKET_LEN,
                                    "DemoLoopbackReceiver received truncated 0xD7 TimeAnnounce ({n} < {PTP_SYNC_PACKET_LEN})"
                                );
                                if let Ok(pkt) = unpack_ptp_time_announce(&buf[..n]) {
                                    let expected_seq = if pkt.is_first {
                                        PTP_SYNC_FIRST_SEQ_WORD
                                    } else {
                                        PTP_SYNC_SEQ_WORD
                                    };
                                    let lead = pkt.next_rtp.wrapping_sub(pkt.playhead_rtp);
                                    assert!(
                                        lead > 0 && (lead as i32) > 0,
                                        "DemoLoopbackReceiver received 0xD7 TimeAnnounce with non-positive lead: playhead={}, next={}, lead_i32={}",
                                        pkt.playhead_rtp,
                                        pkt.next_rtp,
                                        lead as i32
                                    );
                                    assert_eq!(
                                        pkt.sequence, expected_seq,
                                        "DemoLoopbackReceiver received 0xD7 TimeAnnounce with invalid seq word 0x{:04x}",
                                        pkt.sequence
                                    );
                                    stats.timing_packets_received.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            _ => {
                                stats.timing_packets_received.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }
}

fn build_ntp_timing_req(seq: u16, t1_compact: u64) -> [u8; 32] {
    let mut req = [0u8; 32];
    req[0] = 0x80;
    req[1] = 0xD2;
    req[2..4].copy_from_slice(&seq.to_be_bytes());
    req[24..32].copy_from_slice(&t1_compact.to_be_bytes());
    req
}

async fn probe_ntp_timing_once(client_timing_port: u16) -> bool {
    let Ok(sock) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
        return false;
    };
    let t1: u64 = 0x83AA_7E80_0000_0001;
    let req = build_ntp_timing_req(7, t1);
    if sock
        .send_to(&req, (Ipv4Addr::LOCALHOST, client_timing_port))
        .await
        .is_err()
    {
        return false;
    }
    let mut resp = [0u8; 64];
    let Ok(Ok((n, _))) = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        sock.recv_from(&mut resp),
    )
    .await
    else {
        return false;
    };
    if n != 32 || resp[1] != 0xD3 || resp[2..4] != req[2..4] || resp[8..16] != req[24..32] {
        return false;
    }
    let t2 = u64::from_be_bytes([
        resp[16], resp[17], resp[18], resp[19], resp[20], resp[21], resp[22], resp[23],
    ]);
    let t3 = u64::from_be_bytes([
        resp[24], resp[25], resp[26], resp[27], resp[28], resp[29], resp[30], resp[31],
    ]);
    t3 > t2
}

async fn run_ntp_probe_loop(
    socket: UdpSocket,
    mut client_timing_port_rx: watch::Receiver<Option<u16>>,
    stats: Arc<DemoLoopbackStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut seq: u16 = 8;
    let mut buf = [0u8; 64];
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = client_timing_port_rx.changed() => {}
            _ = tick.tick() => {
                let target_port = *client_timing_port_rx.borrow();
                if let Some(port) = target_port {
                    let t1 = 0x83AA_7E80_0001_0000u64.wrapping_add(u64::from(seq));
                    let req = build_ntp_timing_req(seq, t1);
                    seq = seq.wrapping_add(1);
                    let _ = socket.send_to(&req, (Ipv4Addr::LOCALHOST, port)).await;
                }
            }
            res = socket.recv_from(&mut buf) => match res {
                Ok((n, src)) => {
                    if n == NTP_TIMING_PACKET_LEN && buf[1] == 0xD3 {
                        let echoed_seq = u16::from_be_bytes([buf[2], buf[3]]);
                        let expected_t1 =
                            0x83AA_7E80_0001_0000u64.wrapping_add(u64::from(echoed_seq));
                        let t2 = u64::from_be_bytes([
                            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
                        ]);
                        let t3 = u64::from_be_bytes([
                            buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
                        ]);
                        if buf[8..16] == expected_t1.to_be_bytes() && t3 > t2 {
                            stats.ntp_probes_completed.fetch_add(1, Ordering::Relaxed);
                        }
                    } else if n >= NTP_TIMING_PACKET_LEN && matches!(buf[1], 0xD2 | 0x52) {
                        // Answer the client's outbound `0xD2` firewall hole-punch packet with a
                        // valid `0xD3` reply so loopback tests exercise both hole-punch TX and
                        // safe `0xD3` RX handling end-to-end.
                        let t2 = 0x83AA_7E80_0002_0000u64.wrapping_add(u64::from(seq));
                        let t3 = t2.saturating_add(1);
                        if let Some(reply) = pack_ntp_timing_response(&buf[..n], t2, t3) {
                            let _ = socket.send_to(&reply, src).await;
                        }
                    }
                }
                Err(_) => break,
            }
        }
    }
}

fn cseq_from(msg: &HttpMessage) -> u32 {
    msg.header("cseq")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(1)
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

fn build_rtsp_200(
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

fn build_demo_info_response(server_key: &SigningKey) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(
        "deviceID".to_string(),
        BplistValue::String(DEMO_SINK_DEVICE_ID.to_string()),
    );
    root.insert(
        "name".to_string(),
        BplistValue::String(DEMO_SINK_NAME.to_string()),
    );
    root.insert(
        "model".to_string(),
        BplistValue::String(DEMO_SINK_MODEL.to_string()),
    );
    root.insert(
        "features".to_string(),
        BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
    );
    root.insert("statusFlags".to_string(), BplistValue::UInt(0));
    root.insert(
        "sourceVersion".to_string(),
        BplistValue::String("320.20".to_string()),
    );
    root.insert(
        "keepAliveSendStatsAsBody".to_string(),
        BplistValue::Bool(true),
    );
    root.insert(
        "pk".to_string(),
        BplistValue::Data(server_key.verifying_key().as_bytes().to_vec()),
    );

    let mut display = BTreeMap::new();
    display.insert("width".to_string(), BplistValue::UInt(1920));
    display.insert("height".to_string(), BplistValue::UInt(1080));
    display.insert("refreshRate".to_string(), BplistValue::UInt(60));
    root.insert(
        "displays".to_string(),
        BplistValue::Array(vec![BplistValue::Dict(display)]),
    );

    let mut af_96 = BTreeMap::new();
    af_96.insert("type".to_string(), BplistValue::UInt(96));
    af_96.insert(
        "audioInputFormats".to_string(),
        BplistValue::UInt(DEMO_SINK_REALTIME_AUDIO_FORMATS),
    );
    af_96.insert(
        "audioOutputFormats".to_string(),
        BplistValue::UInt(DEMO_SINK_REALTIME_AUDIO_FORMATS),
    );
    root.insert(
        "audioFormats".to_string(),
        BplistValue::Array(vec![BplistValue::Dict(af_96)]),
    );

    let mut supported_formats = BTreeMap::new();
    supported_formats.insert(
        "audioStream".to_string(),
        BplistValue::UInt(DEMO_SINK_REALTIME_AUDIO_FORMATS),
    );
    supported_formats.insert(
        "screenStream".to_string(),
        BplistValue::UInt(DEMO_SINK_REALTIME_AUDIO_FORMATS),
    );
    root.insert(
        "supportedFormats".to_string(),
        BplistValue::Dict(supported_formats),
    );

    build_rtsp_200(1, &[], Some(&BplistValue::Dict(root)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airplay2::video::{build_synthetic_h264_test_frame, SyntheticPatternStyle};
    use crate::airplay2::{AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig};
    use crate::runtime_tokio::{probe_direct_ip_async, TokioAirPlay2Client};
    use crate::sans_io::{OsRng, SessionEvent, TimingMode, TimingProtocolPreference};
    use std::time::Duration;

    #[tokio::test]
    async fn test_demo_loopback_receiver_full_airplay2_session_roundtrip() {
        let receiver = DemoLoopbackReceiver::start()
            .await
            .expect("start DemoLoopbackReceiver");

        // 1. Verify GET /info Direct-IP probe works against loopback
        let probed =
            probe_direct_ip_async(&receiver.control_addr().to_string(), Duration::from_secs(2))
                .await
                .expect("probe demo sink /info");
        assert_eq!(probed.name, DEMO_SINK_NAME);
        assert_eq!(probed.model, DEMO_SINK_MODEL);
        assert!(probed.keep_alive_send_stats_as_body);
        assert_eq!(
            probed.realtime_audio_formats,
            DEMO_SINK_REALTIME_AUDIO_FORMATS
        );
        assert!(probed.supports_48khz_alac());
        assert!(probed.supports_48khz_pcm());
        assert_eq!(probed.preferred_realtime_sample_rate(), 48_000);

        // 2. Drive default primary `"NTP"` AirPlay2Session + TokioAirPlay2Client through
        //    Pair-Verify -> Phase 1 `"timingPort"` `0xD2 -> 0xD3` probe -> Streaming -> Teardown
        let cfg = AirPlay2SessionConfig::new(
            receiver.discovered_device(),
            AirPlay2Auth::PairedCredential(receiver.paired_credential()),
        );
        assert_eq!(
            cfg.timing_protocol,
            TimingProtocolPreference::NtpWithPtpFallback
        );
        let session = AirPlay2Session::new(cfg);
        let mut client = TokioAirPlay2Client::with_rng(probed.ip, session, OsRng);
        client
            .connect_control(probed.port)
            .await
            .expect("connect control");

        let ready = client
            .drive_until_streaming_ready()
            .await
            .expect("drive to StreamingReady");
        let video_data_port = match ready {
            SessionEvent::StreamingReady {
                video_data_port, ..
            } => video_data_port,
            other => panic!("expected StreamingReady, got {other:?}"),
        };
        assert_eq!(client.protocol().timing_mode(), Some(TimingMode::Ntp));
        assert_eq!(client.protocol().clock_id(), 0);
        assert!(client.protocol().local_timing_port() > 0);
        assert_eq!(
            client.protocol().remote_timing_port(),
            receiver.ntp_timing_port()
        );
        assert!(client.protocol().remote_timing_port() > 0);
        assert!(client.protocol().ntp_timing_responses_sent() >= 1);
        assert_eq!(client.protocol().audio_sample_rate(), 48_000);

        // 3. Send avcC CodecData + 3 synthetic H.264 frames + 1 video heartbeat + 3 ALAC audio frames
        let synth = build_synthetic_h264_test_frame(
            320,
            192,
            0,
            SyntheticPatternStyle::AnimatedColorBarsIPcm,
        );
        let avcc_record = synth.avcc_record();
        let avcc_frame = synth.avcc_idr_au();
        let base_pts = client.now_ns();
        client
            .protocol_mut()
            .send_codec_data_for_pts(base_pts, base_pts, &avcc_record)
            .expect("send codec data");
        client.flush_outputs().await.expect("flush codec data");

        for i in 0..3u64 {
            client
                .send_video_frame(
                    &avcc_frame,
                    i == 0,
                    base_pts.saturating_add(i * 16_666_667),
                    320,
                    192,
                )
                .await
                .expect("enqueue video");
            client
                .send_audio_frame(&[0u8; 1408], true)
                .await
                .expect("enqueue audio");
        }
        let hb_now = client.now_ns();
        client
            .protocol_mut()
            .send_video_heartbeat(hb_now)
            .expect("send video heartbeat");
        client.flush_outputs().await.expect("flush video heartbeat");

        tokio::time::sleep(Duration::from_millis(60)).await;
        client
            .request_teardown()
            .await
            .expect("request dual teardown");
        let td_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !client.protocol().is_closed() && tokio::time::Instant::now() < td_deadline {
            let evs = tokio::time::timeout_at(td_deadline, client.step())
                .await
                .expect("teardown timeout")
                .expect("teardown step");
            if evs.iter().any(|e| matches!(e, SessionEvent::Torndown)) {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;

        let snap = receiver.stats().snapshot();
        assert!(snap.info_requests >= 1);
        assert_eq!(snap.pair_verifies_completed, 1);
        assert!(snap.ntp_probes_completed >= 1);
        assert!(snap.codec_data_received >= 2); // cipher probe + explicit CodecData
        assert!(snap.video_frames_received >= 4); // cipher probe IDR + 3 live frames
        assert!(snap.video_keyframes_received >= 2);
        assert!(snap.video_heartbeats_received >= 1);
        assert!(snap.audio_packets_received >= 3);
        assert!(snap.timing_packets_received >= 1);
        assert_eq!(snap.negotiated_audio_sample_rate, 48_000);
        assert_eq!(
            snap.negotiated_audio_format,
            AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO
        );
        assert!(snap.teardowns_received >= 2);

        // Verify DemoLoopbackReceiver rejects any streamType=110 header carrying a 1900-epoch bit 63!
        let pre_hb = snap.video_heartbeats_received;
        let mut rogue = TcpStream::connect((Ipv4Addr::LOCALHOST, video_data_port))
            .await
            .expect("connect rogue video");
        let rogue_hdr = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: PAYLOAD_TYPE_HEARTBEAT,
            frame_flags: 0,
            payload_options: 0x001E,
            network_time: 0x83AA_7E80_0000_0001, // bit 63 == 1 (1900-epoch leak!)
            canvas_width: 0.0,
            canvas_height: 0.0,
            timeline_id: 0,
            source_width: 0.0,
            source_height: 0.0,
        }
        .pack_apple_tv();
        rogue
            .write_all(&rogue_hdr)
            .await
            .expect("write rogue 1900-epoch header");
        let mut eof_probe = [0u8; 1];
        let closed_by_sink =
            tokio::time::timeout(Duration::from_millis(500), rogue.read(&mut eof_probe))
                .await
                .expect("rogue EOF timeout")
                .expect("rogue read");
        assert_eq!(
            closed_by_sink, 0,
            "DemoLoopbackReceiver must reject bit 63 == 1 in streamType=110 network_time"
        );
        assert_eq!(
            receiver.stats().snapshot().video_heartbeats_received,
            pre_hb
        );

        // 4. Also verify explicit `"PTP"` (`PtpWithNtpFallback`) reaches `TimingMode::PtpConfirmed`
        //    with `DEMO_SINK_CLOCK_ID` and passes `(hdr.network_time >> 63) == 0` enforcement on `DemoLoopbackReceiver`.
        let ptp_cfg = AirPlay2SessionConfig::new(
            receiver.discovered_device(),
            AirPlay2Auth::PairedCredential(receiver.paired_credential()),
        )
        .with_timing_protocol(TimingProtocolPreference::PtpWithNtpFallback);
        let ptp_session = AirPlay2Session::new(ptp_cfg);
        let mut ptp_client = TokioAirPlay2Client::with_rng(probed.ip, ptp_session, OsRng);
        ptp_client
            .connect_control(probed.port)
            .await
            .expect("connect ptp control");
        let ptp_ready = ptp_client
            .drive_until_streaming_ready()
            .await
            .expect("drive ptp to StreamingReady");
        assert!(matches!(ptp_ready, SessionEvent::StreamingReady { .. }));
        assert_eq!(
            ptp_client.protocol().timing_mode(),
            Some(TimingMode::PtpConfirmed)
        );
        assert_eq!(ptp_client.protocol().clock_id(), DEMO_SINK_CLOCK_ID);
        let ptp_now = ptp_client.now_ns();
        ptp_client
            .protocol_mut()
            .send_codec_data_for_pts(ptp_now, ptp_now, &avcc_record)
            .expect("send ptp codec data");
        ptp_client
            .send_video_frame(&avcc_frame, true, ptp_now, 320, 192)
            .await
            .expect("send ptp idr");
        ptp_client
            .send_audio_frame(&[0u8; 1408], true)
            .await
            .expect("send ptp audio");
        tokio::time::sleep(Duration::from_millis(40)).await;
        let ptp_snap = receiver.stats().snapshot();
        assert!(ptp_snap.video_frames_received >= snap.video_frames_received + 2);
        assert!(ptp_snap.timing_packets_received > snap.timing_packets_received);
        let _ = ptp_client.request_teardown().await;

        receiver.shutdown().await;
    }

    #[tokio::test]
    async fn test_demo_loopback_receiver_dmap_metadata_artwork_and_progress_roundtrip() {
        let receiver = DemoLoopbackReceiver::start()
            .await
            .expect("start DemoLoopbackReceiver");
        let cfg = AirPlay2SessionConfig::new_audio_only(
            receiver.discovered_device(),
            AirPlay2Auth::PairedCredential(receiver.paired_credential()),
        )
        .with_require_paired(true);
        let session = AirPlay2Session::new(cfg);
        let mut client =
            TokioAirPlay2Client::with_rng(receiver.control_addr().ip(), session, OsRng);
        client
            .connect_control(receiver.control_addr().port())
            .await
            .expect("connect control");
        let ready = client
            .drive_until_streaming_ready()
            .await
            .expect("drive to StreamingReady");
        assert!(matches!(ready, SessionEvent::StreamingReady { .. }));
        assert_eq!(
            client.protocol().auth_mode(),
            Some(crate::sans_io::SessionAuthMode::VerifiedEd25519)
        );

        let meta = NowPlayingMetadata::new("Midnight City")
            .with_artist("M83")
            .with_album("Hurry Up, We're Dreaming")
            .with_persistent_id(0x1122_3344_5566_7788);
        client
            .set_now_playing_metadata(&meta)
            .await
            .expect("send DMAP metadata");

        let png_bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0xDE, 0xAD];
        client
            .set_artwork(MIME_IMAGE_PNG, &png_bytes)
            .await
            .expect("send PNG artwork");

        client
            .set_playback_progress_us(30_000_000, 240_000_000)
            .await
            .expect("send progress");

        // Drive control socket responses so DemoLoopbackReceiver processes all 3 SET_PARAMETERs.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            let snap = receiver.stats().snapshot();
            if snap.dmap_metadata_updates >= 1
                && snap.artwork_updates >= 1
                && snap.progress_updates >= 1
            {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(100), client.step()).await;
        }

        let snap = receiver.stats().snapshot();
        assert_eq!(snap.dmap_metadata_updates, 1);
        assert_eq!(snap.artwork_updates, 1);
        assert_eq!(snap.artwork_bytes_received, png_bytes.len() as u64);
        assert_eq!(snap.progress_updates, 1);
        assert_eq!(receiver.latest_metadata(), Some(meta));
        assert_eq!(
            receiver.latest_artwork(),
            Some((MIME_IMAGE_PNG.to_string(), png_bytes))
        );
        let prog = receiver.latest_progress().expect("recorded progress");
        assert_eq!(
            prog.end_rtp.wrapping_sub(prog.start_rtp),
            240 * client.protocol().audio_sample_rate()
        );

        let _ = client.request_teardown().await;
        receiver.shutdown().await;
    }

    #[tokio::test]
    async fn test_demo_loopback_receiver_propagates_zero_or_inverted_lead_0xd4_panic_on_shutdown() {
        use crate::airplay2::ptp::pack_ntp_time_announce;

        for (bad_playhead, bad_next) in [
            (48_000u32, 48_000u32), // zero lead (`next_rtp == playhead_rtp`)
            (48_000u32, 43_200u32), // inverted lead (`next_rtp < playhead_rtp`, unsigned diff == 4_294_962_496 > 0!)
        ] {
            let receiver = DemoLoopbackReceiver::start()
                .await
                .expect("start DemoLoopbackReceiver");
            let cfg = AirPlay2SessionConfig::new(
                receiver.discovered_device(),
                AirPlay2Auth::PairedCredential(receiver.paired_credential()),
            );
            let session = AirPlay2Session::new(cfg);
            let mut client =
                TokioAirPlay2Client::with_rng(receiver.control_addr().ip(), session, OsRng);
            client
                .connect_control(receiver.control_addr().port())
                .await
                .expect("connect control");
            let ready = client
                .drive_until_streaming_ready()
                .await
                .expect("drive to StreamingReady");
            let audio_ctrl_port = match ready {
                SessionEvent::StreamingReady {
                    audio_control_port, ..
                } => audio_control_port,
                other => panic!("expected StreamingReady, got {other:?}"),
            };

            let rogue_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind rogue udp");
            let bad_d4 =
                pack_ntp_time_announce(bad_playhead, 0x83AA_7FC8_0000_0001, bad_next, true);
            rogue_udp
                .send_to(&bad_d4, (Ipv4Addr::LOCALHOST, audio_ctrl_port))
                .await
                .expect("send bad 0xD4");
            tokio::time::sleep(Duration::from_millis(30)).await;

            let join_res = tokio::spawn(async move {
                receiver.shutdown().await;
            })
            .await;
            let err = join_res.expect_err("shutdown must propagate assertion panic on bad 0xD4");
            assert!(err.is_panic());
        }
    }
}
