// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! AirPlay 2 wireless display protocol engine (`sans-I/O` [`AirPlay2Session`] and submodules).
//!
//! Organizes HAP pairing/verification ([`srp`], [`verify`], [`tlv8`], [`hap`]), RTSP signaling
//! ([`rtsp`], [`http`]), NTP/PTP clock synchronization ([`ptp`]), H.264 screen mirroring
//! ([`video`]), and realtime ALAC/LPCM/RED audio transport ([`audio`]).

pub mod audio;
pub mod dmap;
pub mod hap;
pub mod http;
pub mod ntp;
pub mod ptp;
pub mod rtsp;
pub mod srp;
pub mod tlv8;
pub mod verify;
pub mod video;

pub use dmap::{
    decode_dmap_listing, encode_dmap_listing, sanitize_dmap_string, validate_artwork_payload,
    NowPlayingMetadata, PlaybackProgress, MAX_ARTWORK_BYTES, MAX_DMAP_STRING_CHARS,
    MIME_DMAP_TAGGED, MIME_IMAGE_JPEG, MIME_IMAGE_PNG, MIME_TEXT_PARAMETERS,
};
pub use ntp::{
    can_fallback_to_ntp, compute_ntp_sample, NtpClockSample, NtpTimingMachine, NtpTimingPacket,
    NtpTimingUdpLoop, TimingFallbackReason, TimingProtocol, NTP_TIMING_PROBE_INTERVAL_NS,
};
pub use rtsp::{
    clamp_airplay_volume_db, linear_volume_to_airplay_db, SessionStreamMode, AIRPLAY_VOLUME_MAX_DB,
    AIRPLAY_VOLUME_MIN_DB, AIRPLAY_VOLUME_MUTED_DB, SLOW_TV_RTSP_HANDSHAKE_STEP_TIMEOUT_NS,
};
pub use srp::{
    is_credential_rejected_error, is_identity_verification_mismatch_error,
    is_transient_pairing_rejected_error,
};

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zeroize::Zeroize;

use crate::airplay2::audio::{
    AudioFramer, AudioSenderStats, RealtimeAudioFormat, ALAC_SAMPLES_PER_FRAME,
};
use crate::airplay2::hap::{HapCodec, HapStream};
use crate::airplay2::ntp::MAX_NTP_RESPONSES_PER_SEC;
use crate::airplay2::ptp::{
    compute_playout_lead_samples, configure_voice_qos_udp, unpack_ptp_time_announce,
    ClockSyncMachine, PtpTimeAnnouncer, TimingClock, DEFAULT_PTP_SYNC_INTERVAL,
    NTP_TIMING_PACKET_LEN, NTP_TIMING_RESP_PAYLOAD_TYPE, PTP_PAYLOAD_TYPE, PTP_SYNC_PACKET_LEN,
};
#[allow(deprecated)]
use crate::airplay2::rtsp::RtspSessionManager;
use crate::airplay2::rtsp::{RtspSignalingMachine, RTSP_HANDSHAKE_STEP_TIMEOUT_NS};
use crate::airplay2::srp::{
    DeviceCredential, PairSetupEvent, PairSetupMachine, PairSetupMachineOutcome, PairSetupMode,
};
#[allow(deprecated)]
use crate::airplay2::srp::{PairSetupClient, PairSetupOutcome};
#[allow(deprecated)]
use crate::airplay2::verify::PairVerifyClient;
use crate::airplay2::verify::PairVerifyMachine;
use crate::airplay2::video::{
    build_avcc_record, build_synthetic_h264_test_frame, convert_annex_b_to_avcc, MirrorCipherMode,
    SyntheticPatternStyle, VideoChannelMachine, VideoSender, VideoSenderStats, CIPHER_PROBE_ORDER,
};
use crate::discovery::DiscoveredDevice;
use crate::error::CoreError;
use crate::sans_io::{
    ChannelId, ProtocolInput, ProtocolOutput, RngSource, SansIoProtocol, SessionAuthMode,
    SessionEvent, TimestampNs, TimingMode, TimingProtocolPreference,
};
use crate::traits::{
    AudioFrame, CastSink, PixelFormat, SinkProtocol, SinkTransportStats, VideoFrame,
};

/// Authentication strategy for establishing an AirPlay 2 session.
#[derive(Clone)]
pub enum AirPlay2Auth {
    /// Pair-Verify (`V1`–`V4`) using long-term Ed25519 credentials from full `M1`–`M6` Pair-Setup.
    PairedCredential(DeviceCredential),
    /// Transient HomeKit HAP Pair-Setup (`PIN = "3939"`, `TLVFlags = 0x10`, `M1`–`M4`).
    TransientPin3939,
    /// Full `M1`–`M6` Pair-Setup after `POST /pair-pin-start` (the TV displays a 4-digit PIN that the
    /// caller supplies via [`ProtocolInput::UserPin`] after [`SessionEvent::PinRequired`]), followed by
    /// Pair-Verify on a fresh control connection. Only supported by [`AirPlay2Session`].
    InteractiveOnScreenPin,
    /// Full `M1`–`M6` Pair-Setup using an explicit 4-digit PIN, followed by Pair-Verify on a fresh
    /// control connection.
    ExplicitPin(String),
}

impl AirPlay2Auth {
    /// Returns `true` when this strategy uses the public unauthenticated transient PIN `"3939"`
    /// (suitable for trusted home LANs when no stored credential exists, but vulnerable to active
    /// MitM on untrusted/public networks).
    #[inline]
    pub const fn is_unauthenticated_transient(&self) -> bool {
        matches!(self, Self::TransientPin3939)
    }
}

impl fmt::Debug for AirPlay2Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PairedCredential(cred) => f.debug_tuple("PairedCredential").field(cred).finish(),
            Self::TransientPin3939 => f.write_str("TransientPin3939"),
            Self::InteractiveOnScreenPin => f.write_str("InteractiveOnScreenPin"),
            Self::ExplicitPin(_) => f.debug_tuple("ExplicitPin").field(&"[REDACTED]").finish(),
        }
    }
}

impl Drop for AirPlay2Auth {
    fn drop(&mut self) {
        if let Self::ExplicitPin(pin) = self {
            pin.zeroize();
        }
    }
}

/// Selects the recommended initial [`AirPlay2Auth`] strategy for a discovered receiver:
/// 1. Stored long-term [`DeviceCredential`] -> `Pair-Verify` (`PairedCredential`), never
///    downgrading to unauthenticated transient PIN `"3939"` even if mDNS flags omit `PIN_REQUIRED`,
/// 2. Receiver flags require PIN / one-time pairing -> `InteractiveOnScreenPin`,
/// 3. Otherwise -> HomeKit transient `PIN = "3939"` (`TransientPin3939`), which works out-of-the-box
///    on HomePods and third-party AirPlay 2 TVs (Samsung, LG, Roku, Sony) when no PIN is required.
pub fn recommended_auth_strategy(
    device: &DiscoveredDevice,
    stored_cred: Option<DeviceCredential>,
) -> AirPlay2Auth {
    recommended_auth_strategy_with_policy(device, stored_cred, false)
}

/// Selects the recommended initial [`AirPlay2Auth`] strategy while enforcing an optional
/// `require_paired` policy:
/// - When `stored_cred` is `Some(cred)` -> `AirPlay2Auth::PairedCredential(cred)`.
/// - When `require_paired == true` or `device.requires_pairing()` -> `AirPlay2Auth::InteractiveOnScreenPin`
///   (never selecting unauthenticated transient PIN `"3939"`).
/// - Otherwise -> `AirPlay2Auth::TransientPin3939`.
pub fn recommended_auth_strategy_with_policy(
    device: &DiscoveredDevice,
    stored_cred: Option<DeviceCredential>,
    require_paired: bool,
) -> AirPlay2Auth {
    if let Some(cred) = stored_cred {
        AirPlay2Auth::PairedCredential(cred)
    } else if require_paired || device.requires_pairing() {
        AirPlay2Auth::InteractiveOnScreenPin
    } else {
        AirPlay2Auth::TransientPin3939
    }
}

/// Configuration for [`AirPlay2Sink`].
#[deprecated(
    since = "0.1.0",
    note = "Use sans-I/O AirPlay2Session (with TokioAirPlay2Client) or PairSetupMachine instead"
)]
#[derive(Debug, Clone)]
pub struct AirPlay2SinkConfig {
    pub device: DiscoveredDevice,
    pub auth: AirPlay2Auth,
    /// Media stream topology (`VideoAndAudio` default, or `AudioOnly` omitting `streamType = 110`).
    pub stream_mode: SessionStreamMode,
    /// Optional fixed video cipher mode; `None` probes HAP DataStream ChaCha20-Poly1305 first
    /// and automatically falls back through AES-128-CTR modes if the receiver closes `videoDataPort`.
    pub preferred_video_cipher: Option<MirrorCipherMode>,
    /// Optional explicit realtime audio wire format override; `None` negotiates the receiver's
    /// highest-fidelity lossless format (`48 kHz` ALAC `0x100000` -> `48 kHz` LPCM `0x8000` -> `44.1 kHz` ALAC `0x40000`).
    pub preferred_audio_format: Option<RealtimeAudioFormat>,
    /// Phase 1 Control `SETUP` timing protocol preference (`"NTP"` primary with dedicated
    /// unprivileged `"timingPort"` `0xD2 -> 0xD3` responder and seamless `"PTP"` fallback).
    pub timing_protocol: TimingProtocolPreference,
    pub source_width: u32,
    pub source_height: u32,
    pub ptp_sync_interval: Duration,
    /// Optional `+4.5 dB` TV loudness makeup gain (`false` by default = pure `0 dB` bit-exact passthrough).
    pub apply_tv_loudness_gain: bool,
}

#[allow(deprecated)]
impl AirPlay2SinkConfig {
    pub fn new(device: DiscoveredDevice, auth: AirPlay2Auth) -> Self {
        Self {
            device,
            auth,
            stream_mode: SessionStreamMode::VideoAndAudio,
            preferred_video_cipher: None,
            preferred_audio_format: None,
            timing_protocol: TimingProtocolPreference::NtpWithPtpFallback,
            source_width: 320,
            source_height: 192,
            ptp_sync_interval: DEFAULT_PTP_SYNC_INTERVAL,
            apply_tv_loudness_gain: false,
        }
    }

    /// Creates an [`AirPlay2SinkConfig`] configured for [`SessionStreamMode::AudioOnly`] casting
    /// (`streamType = 96` ALAC audio + clock sync + volume control without `streamType = 110`).
    pub fn new_audio_only(device: DiscoveredDevice, auth: AirPlay2Auth) -> Self {
        Self::new(device, auth).with_stream_mode(SessionStreamMode::AudioOnly)
    }

    /// Configures the session stream topology (`VideoAndAudio` or `AudioOnly`).
    pub fn with_stream_mode(mut self, mode: SessionStreamMode) -> Self {
        self.stream_mode = mode;
        self
    }

    /// Configures the Phase 1 Control `SETUP` timing protocol preference.
    pub fn with_timing_protocol(mut self, pref: TimingProtocolPreference) -> Self {
        self.timing_protocol = pref;
        self
    }
}

/// Production AirPlay 2 (`tvOS 27.2`) receiver sink implementing [`CastSink`].
///
/// Orchestrates HomeKit HAP pairing/verification, ChaCha20-Poly1305 encrypted RTSP control &
/// event channels, unprivileged `"NTP"` (`0xD2/0xD3` + `0xD4`) or `"PTP"` (`0xD7`) clock sync,
/// WMM-prioritized `streamType = 110` video transport, and `streamType = 96` ALAC / LPCM / RFC 2198 RED
/// audio transport via [`AudioFramer`] over `audioDataPort`.
#[deprecated(
    since = "0.1.0",
    note = "Use sans-I/O AirPlay2Session (with TokioAirPlay2Client) or PairSetupMachine instead"
)]
#[allow(deprecated)]
pub struct AirPlay2Sink {
    cfg: AirPlay2SinkConfig,
    rtsp: Option<RtspSessionManager<HapStream<TcpStream>>>,
    pending_ptp_control: Option<(UdpSocket, SocketAddr, Arc<TimingClock>)>,
    audio_control_endpoint: Option<(UdpSocket, SocketAddr)>,
    ptp_announcer: Option<PtpTimeAnnouncer>,
    prior_ptp_packets_sent: u64,
    ntp_fallback_loop: Option<NtpTimingUdpLoop>,
    video_sender: Option<VideoSender>,
    negotiated_protocol_ptp: bool,
    timing_fallback_reason: Option<TimingFallbackReason>,
    negotiated_audio_format: RealtimeAudioFormat,
    audio_framer: Option<Arc<Mutex<AudioFramer>>>,
    live_audio_rtp_ts: Arc<AtomicU32>,
    audio_socket: Option<UdpSocket>,
    audio_data_addr: Option<SocketAddr>,
    last_avcc: Option<Vec<u8>>,
    heartbeats_sent: u64,
    audio_packets_sent: u64,
}

#[allow(deprecated)]
impl AirPlay2Sink {
    pub fn new(cfg: AirPlay2SinkConfig) -> Self {
        let initial_fmt = cfg
            .preferred_audio_format
            .unwrap_or_else(|| cfg.device.preferred_realtime_audio_format());
        Self {
            cfg,
            rtsp: None,
            pending_ptp_control: None,
            audio_control_endpoint: None,
            ptp_announcer: None,
            prior_ptp_packets_sent: 0,
            ntp_fallback_loop: None,
            video_sender: None,
            negotiated_protocol_ptp: false,
            timing_fallback_reason: None,
            negotiated_audio_format: initial_fmt,
            audio_framer: None,
            live_audio_rtp_ts: Arc::new(AtomicU32::new(initial_fmt.initial_rtp_timestamp())),
            audio_socket: None,
            audio_data_addr: None,
            last_avcc: None,
            heartbeats_sent: 0,
            audio_packets_sent: 0,
        }
    }

    fn ensure_ptp_announcer_started(&mut self, initial_rtp: u32) -> Result<(), CoreError> {
        self.live_audio_rtp_ts.store(initial_rtp, Ordering::Release);
        if self.ptp_announcer.is_some() {
            return Ok(());
        }
        let Some((local_udp, remote_ctrl, clock)) = self.pending_ptp_control.take() else {
            return Ok(());
        };
        let fallback_clone = local_udp.try_clone().ok();
        let sr = self.negotiated_audio_format.sample_rate();
        let arrival_render_ms = self
            .rtsp
            .as_ref()
            .and_then(|r| r.audio_params())
            .and_then(|a| a.arrival_to_render_latency_ms);
        let lead_samples = compute_playout_lead_samples(
            sr,
            self.cfg.stream_mode.is_audio_only(),
            arrival_render_ms,
        );
        match PtpTimeAnnouncer::start_with_mode_rate_and_lead(
            local_udp,
            remote_ctrl,
            Arc::clone(&clock),
            self.cfg.ptp_sync_interval,
            Some(Arc::clone(&self.live_audio_rtp_ts)),
            self.audio_framer.as_ref().map(Arc::clone),
            self.negotiated_protocol_ptp,
            sr,
            lead_samples,
        ) {
            Ok(announcer) => {
                self.ptp_announcer = Some(announcer);
                Ok(())
            }
            Err(err)
                if self.negotiated_protocol_ptp
                    && can_fallback_to_ntp(self.cfg.timing_protocol, false) =>
            {
                self.negotiated_protocol_ptp = false;
                self.timing_fallback_reason = Some(TimingFallbackReason::LocalPtpSyncFailed);
                clock.set_sender_master(true);
                if self.ntp_fallback_loop.is_none() {
                    if let Ok(loop_hdl) = NtpTimingUdpLoop::bind_and_start(
                        self.cfg.device.ip.is_ipv6(),
                        None,
                        Arc::clone(&clock),
                    ) {
                        self.ntp_fallback_loop = Some(loop_hdl);
                    }
                }
                let retry_sock = match fallback_clone {
                    Some(s) => s,
                    None => {
                        let bind_addr = if self.cfg.device.ip.is_ipv6() {
                            "[::]:0"
                        } else {
                            "0.0.0.0:0"
                        };
                        UdpSocket::bind(bind_addr).map_err(|_| err)?
                    }
                };
                self.audio_control_endpoint = retry_sock.try_clone().ok().map(|s| (s, remote_ctrl));
                let announcer = PtpTimeAnnouncer::start_with_mode_rate_and_lead(
                    retry_sock,
                    remote_ctrl,
                    clock,
                    self.cfg.ptp_sync_interval,
                    Some(Arc::clone(&self.live_audio_rtp_ts)),
                    self.audio_framer.as_ref().map(Arc::clone),
                    false,
                    sr,
                    lead_samples,
                )?;
                self.ptp_announcer = Some(announcer);
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Returns the configured [`SessionStreamMode`] (`VideoAndAudio` or `AudioOnly`).
    pub fn stream_mode(&self) -> SessionStreamMode {
        self.cfg.stream_mode
    }

    /// Returns `true` when this sink is configured for audio-only casting (zero video setup).
    pub fn is_audio_only(&self) -> bool {
        self.cfg.stream_mode.is_audio_only()
    }

    /// Returns the active [`TimingProtocol`] (`TimingProtocol::Ptp` or `TimingProtocol::Ntp`)
    /// once connected.
    pub fn active_timing_protocol(&self) -> Option<TimingProtocol> {
        self.timing_mode().map(TimingProtocol::from_timing_mode)
    }

    /// Returns the diagnostic [`TimingFallbackReason`] if NTP was selected or fallen back to.
    pub fn timing_fallback_reason(&self) -> Option<TimingFallbackReason> {
        self.timing_fallback_reason.or_else(|| {
            self.rtsp
                .as_ref()
                .and_then(RtspSessionManager::timing_fallback_reason)
        })
    }

    /// Forces automatic fallback from PTP to pure-Rust NTP timing when local PTP synchronization
    /// fails. Restarts the `audioControlPort` announcer in NTP mode (`use_ptp = false`) so
    /// periodic `20`-byte `0xD4` `TimeAnnounce` packets and `0xD5` audio NACK recovery remain
    /// active. Returns `false` if `TimingProtocolPreference::PtpOnly` is configured or not connected.
    pub fn fallback_to_ntp(&mut self, reason: TimingFallbackReason) -> bool {
        if self.cfg.timing_protocol == TimingProtocolPreference::PtpOnly {
            return false;
        }
        let Some(rtsp) = self.rtsp.as_mut() else {
            return false;
        };
        let clock = rtsp.clock();
        self.negotiated_protocol_ptp = false;
        self.timing_fallback_reason = Some(reason);
        rtsp.set_timing_fallback_reason(Some(reason));
        clock.set_sender_master(true);
        let remote = (rtsp.remote_timing_port() > 0)
            .then(|| SocketAddr::new(self.cfg.device.ip, rtsp.remote_timing_port()));
        let was_announcer_running = if let Some(mut announcer) = self.ptp_announcer.take() {
            self.prior_ptp_packets_sent = self
                .prior_ptp_packets_sent
                .saturating_add(announcer.packets_sent());
            announcer.stop();
            true
        } else {
            false
        };
        if self.ntp_fallback_loop.is_none() {
            if let Ok(loop_hdl) = NtpTimingUdpLoop::bind_and_start(
                self.cfg.device.ip.is_ipv6(),
                remote,
                Arc::clone(&clock),
            ) {
                self.ntp_fallback_loop = Some(loop_hdl);
            }
        }
        if was_announcer_running {
            let restart_endpoint = self
                .audio_control_endpoint
                .as_ref()
                .and_then(|(sock, addr)| sock.try_clone().ok().map(|cloned| (cloned, *addr)));
            if let Some((local_udp, remote_ctrl)) = restart_endpoint {
                let sr = self.negotiated_audio_format.sample_rate();
                let arrival_render_ms = self
                    .rtsp
                    .as_ref()
                    .and_then(|r| r.audio_params())
                    .and_then(|a| a.arrival_to_render_latency_ms);
                let lead_samples = compute_playout_lead_samples(
                    sr,
                    self.cfg.stream_mode.is_audio_only(),
                    arrival_render_ms,
                );
                if let Ok(announcer) = PtpTimeAnnouncer::start_with_mode_rate_and_lead(
                    local_udp,
                    remote_ctrl,
                    Arc::clone(&clock),
                    self.cfg.ptp_sync_interval,
                    Some(Arc::clone(&self.live_audio_rtp_ts)),
                    self.audio_framer.as_ref().map(Arc::clone),
                    false,
                    sr,
                    lead_samples,
                ) {
                    self.ptp_announcer = Some(announcer);
                }
            }
        }
        true
    }

    /// Adjusts live playback volume in AirPlay decibels (`[-144.0, 0.0]`, where `-144.0` is muted).
    pub fn set_volume_db(&mut self, volume_db: f32) -> Result<(), CoreError> {
        let rtsp = self
            .rtsp
            .as_mut()
            .ok_or_else(|| CoreError::Unsupported("ThrowBeam sink is not connected".to_string()))?;
        rtsp.set_volume_db(volume_db)
    }

    /// Adjusts live playback volume using a normalized `[0.0, 1.0]` linear slider level.
    pub fn set_volume_linear(&mut self, linear: f32) -> Result<(), CoreError> {
        self.set_volume_db(linear_volume_to_airplay_db(linear))
    }

    /// Returns the most recently set volume level in AirPlay decibels (`[-144.0, 0.0]`).
    pub fn volume_db(&self) -> f32 {
        self.rtsp
            .as_ref()
            .map_or(AIRPLAY_VOLUME_MAX_DB, RtspSessionManager::volume_db)
    }

    /// Sends an explicit ISO/IEC 14496-15 `avcC` decoder configuration record (`0x01`)
    /// before subsequent AVCC video frames.
    pub fn send_codec_data(&mut self, avcc_record: &[u8]) -> Result<(), CoreError> {
        if self.cfg.stream_mode.is_audio_only() {
            return Err(CoreError::Unsupported(
                "cannot send video codec data in AudioOnly AirPlay 2 session mode".to_string(),
            ));
        }
        let sender = self
            .video_sender
            .as_mut()
            .ok_or_else(|| CoreError::Unsupported("ThrowBeam sink is not connected".to_string()))?;
        sender.send_codec_data(avcc_record)?;
        self.last_avcc = Some(avcc_record.to_vec());
        Ok(())
    }

    /// Updates the encoded source dimensions carried in subsequent `CodecData` headers.
    pub fn set_source_dimensions(&mut self, width: u32, height: u32) {
        self.cfg.source_width = width;
        self.cfg.source_height = height;
        if let Some(sender) = self.video_sender.as_mut() {
            sender.set_source_dimensions(width as f32, height as f32);
        }
    }

    /// Sends a zero-length `0x02` video keepalive heartbeat packet over `videoDataPort`.
    pub fn send_video_heartbeat(&mut self) -> Result<(), CoreError> {
        if self.cfg.stream_mode.is_audio_only() {
            return Err(CoreError::Unsupported(
                "cannot send video heartbeat in AudioOnly AirPlay 2 session mode".to_string(),
            ));
        }
        let sender = self
            .video_sender
            .as_mut()
            .ok_or_else(|| CoreError::Unsupported("ThrowBeam sink is not connected".to_string()))?;
        sender.send_heartbeat()
    }

    /// Returns the active negotiated `streamType = 110` video cipher mode.
    pub fn negotiated_video_cipher(&self) -> Option<MirrorCipherMode> {
        self.video_sender.as_ref().map(VideoSender::cipher_mode)
    }

    /// Returns the number of unprivileged `TimeAnnounce` (`0xD4` NTP or `0xD7` PTP) datagrams transmitted.
    pub fn ptp_packets_sent(&self) -> u64 {
        self.prior_ptp_packets_sent.saturating_add(
            self.ptp_announcer
                .as_ref()
                .map_or(0, PtpTimeAnnouncer::packets_sent),
        )
    }

    /// Returns the number of `32`-byte `0xD3` NTP timing responses sent on `"timingPort"`.
    pub fn ntp_timing_responses_sent(&self) -> u64 {
        self.rtsp
            .as_ref()
            .map_or(0, RtspSessionManager::ntp_timing_responses_sent)
    }

    /// Returns the receiver's advertised UDP `"timingPort"` from Phase 1 Control `SETUP` `200 OK`
    /// (`0` if omitted or in `"PTP"` mode).
    pub fn remote_timing_port(&self) -> u16 {
        self.rtsp
            .as_ref()
            .map_or(0, RtspSessionManager::remote_timing_port)
    }

    /// Returns the active timing mode (`Ntp`, `NtpFallback`, `Ptp`, or `PtpConfirmed`) once connected.
    pub fn timing_mode(&self) -> Option<TimingMode> {
        self.rtsp.as_ref()?;
        if !self.negotiated_protocol_ptp {
            let fell_back = matches!(
                self.timing_fallback_reason(),
                Some(
                    TimingFallbackReason::ReceiverRejectedPtpSetup { .. }
                        | TimingFallbackReason::LocalPtpSyncFailed
                )
            ) || (self.cfg.timing_protocol
                == TimingProtocolPreference::PtpWithNtpFallback
                && self.cfg.device.features.supports_ptp());
            if fell_back {
                Some(TimingMode::NtpFallback)
            } else {
                Some(TimingMode::Ntp)
            }
        } else if self.clock_id() != 0 {
            Some(TimingMode::PtpConfirmed)
        } else {
            Some(TimingMode::Ptp)
        }
    }

    /// Returns the negotiated receiver 64-bit PTP `ClockID`.
    pub fn clock_id(&self) -> u64 {
        self.rtsp.as_ref().map_or(0, |r| r.clock().timeline_id())
    }

    /// Returns negotiated receiver ports: `(event_port, audio_control_port, video_data_port)`.
    pub fn negotiated_ports(&self) -> (u16, u16, u16) {
        let Some(rtsp) = self.rtsp.as_ref() else {
            return (0, 0, 0);
        };
        let event_port = rtsp.event_port();
        let audio_ctrl = rtsp.audio_params().map_or(0, |a| a.control_port);
        let video_data = rtsp.video_params().map_or(0, |v| v.data_port);
        (event_port, audio_ctrl, video_data)
    }

    /// Returns the negotiated receiver `streamType = 96` audio `dataPort` (`0` if not negotiated).
    pub fn audio_data_port(&self) -> u16 {
        self.audio_data_addr.map_or(0, |a| a.port())
    }

    /// Returns the negotiated lossless `streamType = 96` audio wire format.
    pub fn negotiated_audio_codec(&self) -> RealtimeAudioFormat {
        self.negotiated_audio_format
    }

    /// Returns the negotiated `streamType = 96` audio sample rate (`48,000 Hz` or `44,100 Hz`).
    pub fn audio_sample_rate(&self) -> u32 {
        self.negotiated_audio_format.sample_rate()
    }

    /// Returns the exact nanosecond duration of one `352`-sample audio frame (`7,333,333 ns` at `48 kHz`).
    pub fn audio_frame_duration_ns(&self) -> u64 {
        self.negotiated_audio_format.frame_duration_ns()
    }

    fn connect_video_channel(
        &self,
        rtsp: &mut RtspSessionManager<HapStream<TcpStream>>,
    ) -> Result<VideoSender, CoreError> {
        let clock = rtsp.clock();
        let secret = rtsp.shared_secret().to_vec();
        let ip = self.cfg.device.ip;
        let src_w = self.cfg.source_width as f32;
        let src_h = self.cfg.source_height as f32;

        if let Some(fixed_mode) = self.cfg.preferred_video_cipher {
            let vp = rtsp
                .video_params()
                .ok_or_else(|| CoreError::Unsupported("missing Phase 3 video params".to_string()))?
                .clone();
            return VideoSender::connect(
                SocketAddr::new(ip, vp.data_port),
                fixed_mode,
                &secret,
                vp.stream_conn_id,
                clock,
                src_w,
                src_h,
            );
        }

        // Probe hardware-verified cipher modes in priority order using a tiny ISO/IEC 14496-10
        // Baseline IDR frame to confirm the receiver accepts decryption and keeps videoDataPort open.
        let probe_frame = build_synthetic_h264_test_frame(
            self.cfg.source_width,
            self.cfg.source_height,
            0,
            SyntheticPatternStyle::CompactGrayI16x16,
        );
        let probe_avcc = probe_frame.avcc_record();
        let probe_idr = probe_frame.avcc_idr_au();

        let modes = CIPHER_PROBE_ORDER;

        for (idx, mode) in modes.iter().copied().enumerate() {
            let vp = if idx == 0 {
                rtsp.video_params()
                    .ok_or_else(|| {
                        CoreError::Unsupported("missing Phase 3 video params".to_string())
                    })?
                    .clone()
            } else {
                match rtsp.setup_video() {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            };

            let Ok(mut sender) = VideoSender::connect(
                SocketAddr::new(ip, vp.data_port),
                mode,
                &secret,
                vp.stream_conn_id,
                clock.clone(),
                probe_frame.width as f32,
                probe_frame.height as f32,
            ) else {
                continue;
            };

            if sender.send_codec_data(&probe_avcc).is_err() {
                continue;
            }
            if sender.send_frame(&probe_idr, true, None).is_err() {
                continue;
            }
            if sender.check_alive(Duration::from_millis(120)).is_ok() {
                return Ok(sender);
            }
        }

        // Fallback to primary HAP DataStream ChaCha20-Poly1305
        let vp = rtsp.setup_video()?;
        VideoSender::connect(
            SocketAddr::new(ip, vp.data_port),
            MirrorCipherMode::HapDataStreamChaCha,
            &secret,
            vp.stream_conn_id,
            clock,
            src_w,
            src_h,
        )
    }
}

type VerifiedControlChannel = (HapStream<TcpStream>, Vec<u8>, Option<Ipv4Addr>);

/// Opens a TCP control connection, runs Pair-Verify `V1`–`V4`, and upgrades the socket in-place
/// to HAP ChaCha20-Poly1305 (`Control-Salt`).
#[allow(deprecated)]
fn connect_pair_verified(
    target_addr: SocketAddr,
    host: &str,
    port: u16,
    cred: &DeviceCredential,
) -> Result<VerifiedControlChannel, CoreError> {
    let mut raw = TcpStream::connect_timeout(&target_addr, Duration::from_secs(5))?;
    raw.set_read_timeout(Some(Duration::from_secs(10)))?;
    raw.set_write_timeout(Some(Duration::from_secs(10)))?;
    let _ = raw.set_nodelay(true);

    let local_v4 = match raw.local_addr().ok().map(|a| a.ip()) {
        Some(IpAddr::V4(v4)) => Some(v4),
        _ => None,
    };

    let verifier = PairVerifyClient::new(host, port, cred);
    let res = verifier.verify_over_stream(&mut raw)?;
    let hap = HapStream::new(raw, &res.write_key, &res.read_key);
    Ok((hap, res.shared_secret.to_vec(), local_v4))
}

#[allow(deprecated)]
impl CastSink for AirPlay2Sink {
    fn protocol(&self) -> SinkProtocol {
        SinkProtocol::AirPlay2
    }

    fn device_info(&self) -> &DiscoveredDevice {
        &self.cfg.device
    }

    fn connect(&mut self) -> Result<(), CoreError> {
        let host = self.cfg.device.ip.to_string();
        let port = self.cfg.device.port;
        let target_addr = SocketAddr::new(self.cfg.device.ip, port);

        // 1. Authenticate over TCP and upgrade socket in-place to HAP ChaCha20-Poly1305
        let (hap_stream, shared_secret, local_ipv4) = match &self.cfg.auth {
            AirPlay2Auth::PairedCredential(cred) => {
                connect_pair_verified(target_addr, &host, port, cred)?
            }
            AirPlay2Auth::ExplicitPin(pin) => {
                let mut setup = PairSetupClient::new(host.clone(), port);
                if self.cfg.stream_mode.is_audio_only() {
                    setup.include_screen_capture_acl = false;
                }
                let pin_owned = pin.clone();
                let cred = setup.pair_setup_full(false, move || Ok(pin_owned))?;
                connect_pair_verified(target_addr, &host, port, &cred)?
            }
            AirPlay2Auth::InteractiveOnScreenPin => {
                return Err(CoreError::Unsupported(
                    "interactive on-screen PIN pairing requires async session \
                     (SessionEvent::PinRequired) or PairSetupClient::pair_setup_full"
                        .to_string(),
                ));
            }
            AirPlay2Auth::TransientPin3939 => {
                let setup = PairSetupClient::new(host, port);
                match setup.pair_transient()? {
                    PairSetupOutcome::TransientSession {
                        shared_secret,
                        mut write_key,
                        mut read_key,
                        stream,
                    } => {
                        let local_v4 = match stream.local_addr().ok().map(|a| a.ip()) {
                            Some(IpAddr::V4(v4)) => Some(v4),
                            _ => None,
                        };
                        let hap = HapStream::new(stream, &write_key, &read_key);
                        write_key.zeroize();
                        read_key.zeroize();
                        (hap, shared_secret, local_v4)
                    }
                    PairSetupOutcome::Paired(_) => {
                        return Err(CoreError::PairingFailed(
                            "unexpected persistent outcome for transient pairing".to_string(),
                        ));
                    }
                }
            }
        };

        // 2. Multi-phase encrypted RTSP signaling
        let mut rtsp = RtspSessionManager::new(
            hap_stream,
            self.cfg.device.id.clone(),
            self.cfg.device.ip,
            port,
            shared_secret,
        )?;
        rtsp.set_stream_mode(self.cfg.stream_mode);
        let receiver_lacks_ptp = !self.cfg.device.features.supports_ptp();
        let effective_timing_pref = match self.cfg.timing_protocol {
            TimingProtocolPreference::PtpWithNtpFallback if receiver_lacks_ptp => {
                rtsp.set_timing_fallback_reason(Some(TimingFallbackReason::ReceiverLacksPtp));
                TimingProtocolPreference::NtpOnly
            }
            other => other,
        };
        rtsp.set_timing_preference(effective_timing_pref);
        let target_audio_fmt = self
            .cfg
            .preferred_audio_format
            .unwrap_or_else(|| self.cfg.device.preferred_realtime_audio_format());
        rtsp.set_preferred_audio_format(target_audio_fmt);
        rtsp.options()?;
        rtsp.setup_control(local_ipv4)?;
        self.negotiated_protocol_ptp = rtsp.negotiated_protocol_ptp();
        self.timing_fallback_reason = rtsp.timing_fallback_reason();
        rtsp.setup_audio()?;
        let neg_audio_fmt = rtsp.negotiated_audio_codec();
        self.negotiated_audio_format = neg_audio_fmt;
        if self.cfg.stream_mode.includes_video() {
            rtsp.setup_video()?;
        }
        rtsp.start_streaming()?;

        // 3. Stage unprivileged PTP TimeAnnounce (0xD7) + NACK responder socket for audioControlPort.
        // Anchored lazily at the exact moment the first audio frame is encoded (or first video
        // frame in video-only mode) so the 120 ms video cipher probe never pushes the initial
        // PTP playhead ahead of audio packet #1 (which would cause tvOS to drop all audio as late).
        if let Some(audio_ctrl_port) = rtsp.audio_params().map(|a| a.control_port) {
            if audio_ctrl_port > 0 {
                let local_udp = match rtsp.take_local_audio_control_socket() {
                    Some(sock) => sock,
                    None => {
                        let bind_addr = if self.cfg.device.ip.is_ipv6() {
                            "[::]:0"
                        } else {
                            "0.0.0.0:0"
                        };
                        UdpSocket::bind(bind_addr)?
                    }
                };
                let remote_ctrl = SocketAddr::new(self.cfg.device.ip, audio_ctrl_port);
                self.audio_control_endpoint = local_udp.try_clone().ok().map(|s| (s, remote_ctrl));
                self.pending_ptp_control = Some((local_udp, remote_ctrl, rtsp.clock()));
            }
        }

        // 4. Prepare streamType = 96 ALAC / LPCM / RFC 2198 RED audio transport over audioDataPort
        if let Some((audio_key, data_port, audio_fmt, redundant_audio)) = rtsp
            .audio_params()
            .map(|a| (a.audio_key, a.data_port, a.audio_format, a.redundant_audio))
        {
            if data_port > 0 {
                let bind_addr = if self.cfg.device.ip.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                let sock = UdpSocket::bind(bind_addr)?;
                configure_voice_qos_udp(&sock);
                self.live_audio_rtp_ts
                    .store(audio_fmt.initial_rtp_timestamp(), Ordering::Release);
                self.audio_framer = Some(Arc::new(Mutex::new(
                    AudioFramer::with_format(
                        &audio_key,
                        self.cfg.apply_tv_loudness_gain,
                        audio_fmt,
                    )
                    .with_redundant_audio(redundant_audio),
                )));
                self.audio_socket = Some(sock);
                self.audio_data_addr = Some(SocketAddr::new(self.cfg.device.ip, data_port));
            }
        }

        // 5. Connect streamType = 110 TCP video transport (omitted completely in AudioOnly mode)
        if self.cfg.stream_mode.includes_video() {
            let video_sender = self.connect_video_channel(&mut rtsp)?;
            self.video_sender = Some(video_sender);
        } else {
            self.video_sender = None;
        }
        self.rtsp = Some(rtsp);
        Ok(())
    }

    fn send_video_frame(&mut self, frame: &VideoFrame) -> Result<(), CoreError> {
        if self.cfg.stream_mode.is_audio_only() {
            return Err(CoreError::Unsupported(
                "cannot send video frames in AudioOnly AirPlay 2 session mode".to_string(),
            ));
        }
        if self.ptp_announcer.is_none() && self.pending_ptp_control.is_some() {
            let cur_rtp = self.live_audio_rtp_ts.load(Ordering::Acquire);
            self.ensure_ptp_announcer_started(cur_rtp)?;
        }

        let sender = self
            .video_sender
            .as_mut()
            .ok_or_else(|| CoreError::Unsupported("ThrowBeam sink is not connected".to_string()))?;

        if frame.width > 0 && frame.height > 0 {
            sender.set_source_dimensions(frame.width as f32, frame.height as f32);
        }

        match frame.format {
            PixelFormat::H264Avcc => {
                sender.send_frame(&frame.inline_payload, frame.is_keyframe, None)
            }
            PixelFormat::H264AnnexB => {
                let converted = convert_annex_b_to_avcc(&frame.inline_payload)?;
                let is_idr = frame.is_keyframe || converted.is_idr;
                if is_idr {
                    if let (Some(sps), Some(pps)) =
                        (converted.sps.as_deref(), converted.pps.as_deref())
                    {
                        let avcc = build_avcc_record(sps, pps, true);
                        sender.send_codec_data(&avcc)?;
                        self.last_avcc = Some(avcc);
                    } else if let Some(avcc) = self.last_avcc.as_deref() {
                        sender.send_codec_data(avcc)?;
                    }
                }
                sender.send_frame(&converted.avcc_payload, is_idr, None)
            }
            other => Err(CoreError::Unsupported(format!(
                "send_video_frame requires encoded H264Avcc or H264AnnexB, got {other:?}"
            ))),
        }
    }

    /// Encodes (`PcmS16Le` 352-sample frames -> Apple ALAC verbatim) or forwards (`Alac`) the frame,
    /// encrypts it as an RFC 2198 RED (`PT = 97`) ChaCha20-Poly1305 RTP datagram via [`AudioFramer`],
    /// and transmits it over UDP to the receiver's negotiated `audioDataPort`.
    fn send_audio_frame(&mut self, frame: &AudioFrame) -> Result<(), CoreError> {
        let framer_arc = self
            .audio_framer
            .as_ref()
            .ok_or_else(|| {
                CoreError::Unsupported(
                    "ThrowBeam audio stream is not connected (no negotiated audioDataPort)"
                        .to_string(),
                )
            })?
            .clone();
        let (packet, pre_rtp, post_rtp) = {
            let mut guard = framer_arc.lock().unwrap_or_else(|e| e.into_inner());
            let pre_rtp = guard.current_rtp_timestamp();
            let packet = guard.frame_audio(frame)?;
            let post_rtp = guard.current_rtp_timestamp();
            (packet, pre_rtp, post_rtp)
        };

        // Anchor initial PTP TimeAnnounce (0x90 0xD7) at the exact moment frame 0 is ready
        if self.audio_packets_sent == 0 {
            if self.ptp_announcer.is_none() {
                self.ensure_ptp_announcer_started(pre_rtp)?;
            } else if let Some(ref announcer) = self.ptp_announcer {
                self.live_audio_rtp_ts.store(pre_rtp, Ordering::Release);
                announcer.request_reanchor();
            }
        }

        let (Some(sock), Some(addr)) = (self.audio_socket.as_ref(), self.audio_data_addr) else {
            return Err(CoreError::Unsupported(
                "ThrowBeam audio UDP socket is not bound".to_string(),
            ));
        };
        sock.send_to(&packet, addr)?;
        self.live_audio_rtp_ts.store(post_rtp, Ordering::Release);
        self.audio_packets_sent = self.audio_packets_sent.saturating_add(1);
        Ok(())
    }

    fn heartbeat_tick(&mut self) -> Result<(), CoreError> {
        if let Some(rtsp) = self.rtsp.as_mut() {
            rtsp.send_feedback()?;
            self.heartbeats_sent += 1;
        }
        Ok(())
    }

    fn stats(&self) -> SinkTransportStats {
        let v = self
            .video_sender
            .as_ref()
            .map(VideoSender::stats)
            .unwrap_or_default();
        let a = self
            .audio_framer
            .as_ref()
            .map(|f| f.lock().unwrap_or_else(|e| e.into_inner()).stats())
            .unwrap_or_default();
        SinkTransportStats {
            video_frames_sent: v.frames_sent,
            video_keyframes_sent: v.keyframes_sent,
            video_bytes_sent: v.bytes_sent,
            audio_packets_sent: self.audio_packets_sent,
            audio_nacks_received: a.nacks_received,
            audio_retransmits_sent: a.retransmits_sent,
            avg_write_latency_us: v.avg_write_latency_us,
            heartbeats_sent: self.heartbeats_sent,
        }
    }

    fn teardown(&mut self) -> Result<(), CoreError> {
        self.pending_ptp_control = None;
        if let Some(mut ptp) = self.ptp_announcer.take() {
            ptp.stop();
        }
        self.audio_control_endpoint = None;
        if let Some(mut ntp_loop) = self.ntp_fallback_loop.take() {
            ntp_loop.stop();
        }
        self.video_sender = None;
        self.audio_framer = None;
        self.audio_socket = None;
        self.audio_data_addr = None;
        if let Some(mut rtsp) = self.rtsp.take() {
            rtsp.teardown()?;
        }
        Ok(())
    }
}

#[allow(deprecated)]
impl Drop for AirPlay2Sink {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

// ============================================================================
// Shared Handshake Timeouts & NTP -> PTP Fallback Predicates
// ============================================================================

/// If an automatic [`TimingProtocolPreference::NtpWithPtpFallback`] handshake stalls (or fails
/// with a timeout error) while `ntp_timing_responses_sent() == 0` on a PTP-capable receiver
/// (typically caused by a host firewall dropping inbound UDP `0xD2` probes), callers cleanly
/// close and reconnect once using [`TimingProtocolPreference::PtpOnly`].
pub const NTP_HANDSHAKE_STALL_FALLBACK_TIMEOUT: Duration = Duration::from_millis(3500);

/// Hard upper bound on cumulative **network** handshake time (excluding interactive PIN input)
/// across control-socket connect, handshake stepping, PIN submission, and any automatic
/// `NTP -> PTP` retry so connecting never hangs indefinitely.
pub const OUTER_CONNECTING_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Bounded best-effort `TEARDOWN` window when closing a stalled NTP client prior to reconnecting
/// once in [`TimingProtocolPreference::PtpOnly`] mode.
pub const FALLBACK_STALLED_TEARDOWN_TIMEOUT: Duration = Duration::from_millis(200);

/// Bounded best-effort `TEARDOWN` window when the user cancels during connecting after the
/// control channel has opened so the receiver stops probing immediately.
pub const CANCEL_CONNECTING_TEARDOWN_TIMEOUT: Duration = Duration::from_millis(250);

/// Handshake timeout policy shared by `throwbeam-cli` and `throwbeam-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeTimeouts {
    pub ntp_stall_fallback: Duration,
    pub outer_connecting: Duration,
    pub fallback_teardown: Duration,
    pub cancel_teardown: Duration,
}

impl HandshakeTimeouts {
    /// Production default timeout policy (`3.5 s` NTP stall fallback, `15 s` outer connecting
    /// budget, `200 ms` stalled-fallback teardown, `250 ms` cancel teardown).
    pub const DEFAULT: Self = Self {
        ntp_stall_fallback: NTP_HANDSHAKE_STALL_FALLBACK_TIMEOUT,
        outer_connecting: OUTER_CONNECTING_HANDSHAKE_TIMEOUT,
        fallback_teardown: FALLBACK_STALLED_TEARDOWN_TIMEOUT,
        cancel_teardown: CANCEL_CONNECTING_TEARDOWN_TIMEOUT,
    };
}

impl Default for HandshakeTimeouts {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Returns `true` when `err` represents a network/handshake timeout eligible for automatic
/// `NTP -> PTP` fallback (never classifying pairing, crypto, or invalid-argument failures as
/// timeouts).
#[inline]
pub fn is_handshake_timeout_error(err: &CoreError) -> bool {
    if matches!(
        err,
        CoreError::PairingFailed(_)
            | CoreError::IdentityVerificationMismatch(_)
            | CoreError::Crypto(_)
            | CoreError::InvalidArgument(_)
    ) {
        return false;
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("timed out") || lower.contains("timeout")
}

/// Returns `true` when a stalled or timed-out handshake attempt may reconnect once in
/// [`TimingProtocolPreference::PtpOnly`] mode.
#[inline]
pub fn can_fallback_to_ptp(
    timing_pref: TimingProtocolPreference,
    supports_ptp: bool,
    fell_back_to_ptp: bool,
    ntp_timing_responses_sent: u64,
    pin_submitted_awaiting_pair: bool,
) -> bool {
    !pin_submitted_awaiting_pair
        && timing_pref == TimingProtocolPreference::NtpWithPtpFallback
        && supports_ptp
        && !fell_back_to_ptp
        && ntp_timing_responses_sent == 0
}

// ============================================================================
// Unified pure sans-I/O AirPlay 2 Session
// ============================================================================

/// Configuration for the pure `sans-I/O` [`AirPlay2Session`].
#[derive(Debug, Clone)]
pub struct AirPlay2SessionConfig {
    pub device: DiscoveredDevice,
    pub auth: AirPlay2Auth,
    /// Media stream topology (`VideoAndAudio` default, or `AudioOnly` omitting `streamType = 110`).
    pub stream_mode: SessionStreamMode,
    /// Optional fixed video cipher mode; `None` probes encrypted modes only (`HapDataStreamChaCha`
    /// -> `Aes128CtrStreamKey16` -> `Aes128CtrEaZero16` -> `Aes128CtrStreamKey32`) and never
    /// silently downgrades to plaintext. Pass `Some(MirrorCipherMode::Unencrypted)` explicitly for
    /// diagnostic plaintext mirroring.
    pub preferred_video_cipher: Option<MirrorCipherMode>,
    /// Optional explicit realtime audio wire format override; `None` negotiates the receiver's
    /// highest-fidelity lossless format (`48 kHz` ALAC `0x100000` -> `48 kHz` LPCM `0x8000` -> `44.1 kHz` ALAC `0x40000`).
    pub preferred_audio_format: Option<RealtimeAudioFormat>,
    /// Phase 1 Control `SETUP` timing protocol preference (`"NTP"` primary with dedicated
    /// unprivileged `ChannelId::TimingUdp` `"timingPort"` `0xD2 -> 0xD3` responder and seamless
    /// `"PTP"` fallback by default).
    pub timing_protocol: TimingProtocolPreference,
    /// Optional custom per-step RTSP handshake timeout in nanoseconds (`None` uses the default
    /// `6.0 s` [`rtsp::RTSP_HANDSHAKE_STEP_TIMEOUT_NS`]; use [`SLOW_TV_RTSP_HANDSHAKE_STEP_TIMEOUT_NS`]
    /// for slower third-party smart TVs).
    pub rtsp_step_timeout_ns: Option<TimestampNs>,
    /// Optional PTP `ClockID` confirmation deadline in nanoseconds (`None` preserves `tvOS 27.2+`
    /// port-override continuous PTP when `ClockID == 0`; `Some(ns)` automatically triggers
    /// [`TimingFallbackReason::LocalPtpSyncFailed`] -> NTP fallback if `ClockID` stays `0` past `ns`).
    pub ptp_confirm_timeout_ns: Option<TimestampNs>,
    pub source_width: u32,
    pub source_height: u32,
    /// Includes the `Tag 0x12` OPACK `ScreenCapture` ACL in non-interactive Pair-Setup `M5`.
    pub include_screen_capture_acl: bool,
    /// Injected wall-clock Unix seconds recorded in [`DeviceCredential::paired_at_unix`].
    pub paired_at_unix: u64,
    /// Optional `+4.5 dB` TV loudness makeup gain (`false` by default = pure `0 dB` bit-exact passthrough).
    pub apply_tv_loudness_gain: bool,
    /// Stop cleanly after Pair-Setup completes instead of reconnecting for Pair-Verify or starting
    /// RTSP signaling (`false` by default). Useful for standalone pairing flows.
    pub pair_only: bool,
    /// Require verified Ed25519 `Pair-Verify` authentication (`false` by default). When `true`,
    /// [`AirPlay2Session`] hard-blocks unauthenticated [`AirPlay2Auth::TransientPin3939`] before
    /// sending any pairing packets and refuses any downgrade away from verified Ed25519 pairing.
    pub require_paired: bool,
}

impl AirPlay2SessionConfig {
    pub fn new(device: DiscoveredDevice, auth: AirPlay2Auth) -> Self {
        Self {
            device,
            auth,
            stream_mode: SessionStreamMode::VideoAndAudio,
            preferred_video_cipher: None,
            preferred_audio_format: None,
            timing_protocol: TimingProtocolPreference::NtpWithPtpFallback,
            rtsp_step_timeout_ns: None,
            ptp_confirm_timeout_ns: None,
            source_width: 320,
            source_height: 192,
            include_screen_capture_acl: true,
            paired_at_unix: 0,
            apply_tv_loudness_gain: false,
            pair_only: false,
            require_paired: false,
        }
    }

    /// Creates an [`AirPlay2SessionConfig`] configured for [`SessionStreamMode::AudioOnly`] casting
    /// (`streamType = 96` ALAC audio + clock sync + live volume control, omitting `streamType = 110`
    /// video setup and `ScreenCapture` ACL).
    pub fn new_audio_only(device: DiscoveredDevice, auth: AirPlay2Auth) -> Self {
        Self::new(device, auth).with_stream_mode(SessionStreamMode::AudioOnly)
    }

    /// Configures the session stream topology (`VideoAndAudio` or `AudioOnly`).
    ///
    /// Automatically disables `include_screen_capture_acl` when `AudioOnly` is selected.
    pub fn with_stream_mode(mut self, mode: SessionStreamMode) -> Self {
        self.stream_mode = mode;
        if mode.is_audio_only() {
            self.include_screen_capture_acl = false;
        }
        self
    }

    /// Configures the Phase 1 Control `SETUP` timing protocol preference.
    pub fn with_timing_protocol(mut self, pref: TimingProtocolPreference) -> Self {
        self.timing_protocol = pref;
        self
    }

    /// Overrides the preferred realtime audio wire format.
    pub fn with_preferred_audio_format(mut self, format: RealtimeAudioFormat) -> Self {
        self.preferred_audio_format = Some(format);
        self
    }

    /// Overrides the per-step RTSP handshake timeout (e.g., [`SLOW_TV_RTSP_HANDSHAKE_STEP_TIMEOUT_NS`]).
    pub fn with_rtsp_step_timeout_ns(mut self, timeout_ns: TimestampNs) -> Self {
        self.rtsp_step_timeout_ns = Some(timeout_ns);
        self
    }

    /// Configures an optional PTP `ClockID` confirmation deadline before automatically falling back
    /// to NTP timing ([`TimingFallbackReason::LocalPtpSyncFailed`]).
    pub fn with_ptp_confirm_timeout_ns(mut self, timeout_ns: TimestampNs) -> Self {
        self.ptp_confirm_timeout_ns = Some(timeout_ns);
        self
    }

    /// Configures whether verified Ed25519 `Pair-Verify` authentication is mandatory (hard-blocking
    /// unauthenticated transient PIN `"3939"`).
    pub fn with_require_paired(mut self, require_paired: bool) -> Self {
        self.require_paired = require_paired;
        self
    }

    /// Returns the `Host:` header / RTSP authority (`IP:PORT`) for the target receiver.
    pub fn host_header(&self) -> String {
        SocketAddr::new(self.device.ip, self.device.port).to_string()
    }
}

enum SessionPhase {
    AwaitingControlConnect,
    PairSetup(Box<PairSetupMachine>),
    AwaitingVerifyReconnect(DeviceCredential),
    PairVerify(Box<PairVerifyMachine>),
    Signaling,
    Closed,
}

/// Unified, deterministic, socketless AirPlay 2 sender session implementing [`SansIoProtocol`].
///
/// Composes [`PairSetupMachine`] / [`PairVerifyMachine`] -> [`RtspSignalingMachine`] ->
/// [`ClockSyncMachine`] + [`VideoChannelMachine`] + [`AudioFramer`], emitting:
/// - [`SessionEvent::PinRequired`] after `POST /pair-pin-start`,
/// - [`SessionEvent::Paired`] after full `M1`–`M6` Pair-Setup,
/// - [`SessionEvent::TimingNegotiated`] whenever the PTP (`0xD7`) / NTP (`0xD4`) mode or `ClockID` changes,
/// - [`SessionEvent::StreamingReady`] once the `streamType = 110` cipher probe locks,
/// - [`SessionEvent::Torndown`] after the Dual `TEARDOWN` completes.
pub struct AirPlay2Session {
    cfg: AirPlay2SessionConfig,
    phase: SessionPhase,
    clock: Arc<TimingClock>,
    local_ipv4: Option<[u8; 4]>,
    rtsp: Option<RtspSignalingMachine>,
    video: Option<VideoChannelMachine>,
    clock_sync: Option<ClockSyncMachine>,
    reported_timing: Option<(TimingMode, u64)>,
    timing_fallback_reason: Option<TimingFallbackReason>,
    ptp_confirm_deadline_ns: Option<TimestampNs>,
    clock_start_ns: TimestampNs,
    last_audio_enqueue_ns: Option<TimestampNs>,
    audio_framer: Option<AudioFramer>,
    audio_ctrl_ntp_responses_sent: u64,
    audio_ctrl_ntp_window_start_ns: Option<TimestampNs>,
    audio_ctrl_ntp_in_window: u32,
    pair_verify_deadline_ns: Option<TimestampNs>,
    auth_mode: Option<SessionAuthMode>,
    streaming_ready: bool,
    tearing_down: bool,
    out_queue: VecDeque<ProtocolOutput>,
}

impl AirPlay2Session {
    /// Creates a new session and queues `ProtocolOutput::ConnectTcp { channel: ControlTcp }`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # fn main() -> Result<(), throwbeam_core::CoreError> {
    /// use std::net::{IpAddr, Ipv4Addr};
    /// use throwbeam_core::{
    ///     AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig, ChannelId, DeterministicRng,
    ///     DiscoveredDevice, ProtocolInput, ProtocolOutput, SansIoProtocol,
    /// };
    ///
    /// let txt = vec![
    ///     "deviceid=02:AA:BB:CC:DD:01".to_string(),
    ///     "features=0x4A7FDFD5,0x3C177FDE".to_string(),
    /// ];
    /// let device = DiscoveredDevice::from_txt(
    ///     "Living Room",
    ///     Some("Living-Room.local."),
    ///     IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
    ///     7000,
    ///     &txt,
    /// );
    /// let mut session = AirPlay2Session::new(AirPlay2SessionConfig::new(
    ///     device,
    ///     AirPlay2Auth::TransientPin3939,
    /// ));
    /// assert_eq!(
    ///     session.poll_output(),
    ///     Some(ProtocolOutput::ConnectTcp {
    ///         channel: ChannelId::ControlTcp,
    ///         port: 7000,
    ///     })
    /// );
    ///
    /// let mut rng = DeterministicRng::new(42);
    /// session.handle_input(
    ///     1_000_000,
    ///     ProtocolInput::TcpConnected {
    ///         channel: ChannelId::ControlTcp,
    ///         local_ip: Some([192, 0, 2, 10]),
    ///     },
    ///     &mut rng,
    /// )?;
    ///
    /// match session.poll_output() {
    ///     Some(ProtocolOutput::SendTcp {
    ///         channel: ChannelId::ControlTcp,
    ///         bytes,
    ///     }) => assert!(bytes.starts_with(b"POST /pair-setup HTTP/1.1\r\n")),
    ///     other => panic!("expected Pair-Setup M1 POST request, got {other:?}"),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(cfg: AirPlay2SessionConfig) -> Self {
        let mut out_queue = VecDeque::new();
        out_queue.push_back(ProtocolOutput::ConnectTcp {
            channel: ChannelId::ControlTcp,
            port: cfg.device.port,
        });
        Self {
            cfg,
            phase: SessionPhase::AwaitingControlConnect,
            clock: Arc::new(TimingClock::new(0, 0)),
            local_ipv4: None,
            rtsp: None,
            video: None,
            clock_sync: None,
            reported_timing: None,
            timing_fallback_reason: None,
            ptp_confirm_deadline_ns: None,
            clock_start_ns: 0,
            last_audio_enqueue_ns: None,
            audio_framer: None,
            audio_ctrl_ntp_responses_sent: 0,
            audio_ctrl_ntp_window_start_ns: None,
            audio_ctrl_ntp_in_window: 0,
            pair_verify_deadline_ns: None,
            auth_mode: None,
            streaming_ready: false,
            tearing_down: false,
            out_queue,
        }
    }

    pub fn config(&self) -> &AirPlay2SessionConfig {
        &self.cfg
    }

    /// Returns the established [`SessionAuthMode`] (`VerifiedEd25519` or `TransientPin3939`) once
    /// HAP authentication completes (`None` while pairing/verifying or if auth failed).
    pub fn auth_mode(&self) -> Option<SessionAuthMode> {
        self.auth_mode
    }

    /// Returns `true` once [`SessionEvent::StreamingReady`] has been emitted.
    pub fn is_streaming_ready(&self) -> bool {
        self.streaming_ready && !self.tearing_down
    }

    /// Returns `true` after the Dual `TEARDOWN` completed or the session was closed.
    pub fn is_closed(&self) -> bool {
        matches!(self.phase, SessionPhase::Closed)
    }

    /// Returns the receiver's 64-bit PTP `ClockID` (`0` until negotiated).
    pub fn clock_id(&self) -> u64 {
        self.clock.timeline_id()
    }

    /// Returns the shared presentation timeline clock.
    pub fn clock(&self) -> &Arc<TimingClock> {
        &self.clock
    }

    /// Returns the current PTP / NTP timing mode once clock synchronization has started.
    pub fn timing_mode(&self) -> Option<TimingMode> {
        self.clock_sync.as_ref().map(ClockSyncMachine::mode)
    }

    /// Returns the active negotiated [`TimingProtocol`] (`TimingProtocol::Ptp` or
    /// `TimingProtocol::Ntp`) for UI/CLI diagnostics once Phase 1 Control `SETUP` completes.
    pub fn active_timing_protocol(&self) -> Option<TimingProtocol> {
        self.timing_mode()
            .map(TimingProtocol::from_timing_mode)
            .or_else(|| {
                self.rtsp
                    .as_ref()
                    .and_then(RtspSignalingMachine::active_timing_protocol)
            })
    }

    /// Returns the diagnostic [`TimingFallbackReason`] if NTP was selected or fallen back to.
    pub fn timing_fallback_reason(&self) -> Option<TimingFallbackReason> {
        self.timing_fallback_reason.or_else(|| {
            self.rtsp
                .as_ref()
                .and_then(RtspSignalingMachine::timing_fallback_reason)
        })
    }

    /// Returns the configured [`SessionStreamMode`] (`VideoAndAudio` or `AudioOnly`).
    pub fn stream_mode(&self) -> SessionStreamMode {
        self.cfg.stream_mode
    }

    /// Returns `true` when this session runs in audio-only mode (no `streamType = 110` video).
    pub fn is_audio_only(&self) -> bool {
        self.cfg.stream_mode.is_audio_only()
    }

    /// Returns the most recently requested volume level in AirPlay decibels (`[-144.0, 0.0]`).
    pub fn volume_db(&self) -> f32 {
        self.rtsp
            .as_ref()
            .map_or(AIRPLAY_VOLUME_MAX_DB, RtspSignalingMachine::volume_db)
    }

    /// Queues a live `SET_PARAMETER` `volume: <dB>\r\n` adjustment (`[-144.0, 0.0]`, where `-144.0`
    /// is mute) over the encrypted HAP control channel.
    pub fn set_volume_db(&mut self, now_ns: TimestampNs, volume_db: f32) -> Result<(), CoreError> {
        let rtsp = self.rtsp.as_mut().ok_or_else(|| {
            CoreError::Unsupported(
                "cannot adjust volume before AirPlay 2 signaling is active".to_string(),
            )
        })?;
        rtsp.advance_now_ns(now_ns);
        rtsp.set_volume_db(volume_db)?;
        while let Some(out) = rtsp.poll_output() {
            self.out_queue.push_back(out);
        }
        Ok(())
    }

    /// Queues a live volume adjustment using a normalized `[0.0, 1.0]` linear slider level.
    pub fn set_volume_linear(&mut self, now_ns: TimestampNs, linear: f32) -> Result<(), CoreError> {
        self.set_volume_db(now_ns, linear_volume_to_airplay_db(linear))
    }

    /// Queues a non-blocking encrypted `SET_PARAMETER` (`application/x-dmap-tagged`) carrying
    /// Now-Playing track metadata stamped with the current audio `RTP-Info: rtptime=<u32>`.
    pub fn set_now_playing_metadata(
        &mut self,
        now_ns: TimestampNs,
        metadata: &NowPlayingMetadata,
    ) -> Result<(), CoreError> {
        let rtp_time = self.current_rtp(now_ns);
        let rtsp = self.rtsp.as_mut().ok_or_else(|| {
            CoreError::Unsupported(
                "cannot send Now-Playing metadata before AirPlay 2 signaling is active".to_string(),
            )
        })?;
        rtsp.advance_now_ns(now_ns);
        rtsp.set_dmap_metadata(metadata, rtp_time)?;
        while let Some(out) = rtsp.poll_output() {
            self.out_queue.push_back(out);
        }
        Ok(())
    }

    /// Queues a non-blocking encrypted `SET_PARAMETER` (`image/png` or `image/jpeg`) carrying
    /// album artwork bytes stamped with the current audio `RTP-Info: rtptime=<u32>`.
    pub fn set_artwork(
        &mut self,
        now_ns: TimestampNs,
        mime_type: &str,
        image_bytes: &[u8],
    ) -> Result<(), CoreError> {
        let rtp_time = self.current_rtp(now_ns);
        let rtsp = self.rtsp.as_mut().ok_or_else(|| {
            CoreError::Unsupported(
                "cannot send album artwork before AirPlay 2 signaling is active".to_string(),
            )
        })?;
        rtsp.advance_now_ns(now_ns);
        rtsp.set_artwork(mime_type, image_bytes, rtp_time)?;
        while let Some(out) = rtsp.poll_output() {
            self.out_queue.push_back(out);
        }
        Ok(())
    }

    /// Queues a non-blocking encrypted `SET_PARAMETER` (`text/parameters`) carrying track
    /// playback progress (`"progress: start/curr/end\r\n"`) stamped with `RTP-Info: rtptime=<u32>`.
    pub fn set_playback_progress(
        &mut self,
        now_ns: TimestampNs,
        progress: PlaybackProgress,
    ) -> Result<(), CoreError> {
        let rtp_time = self.current_rtp(now_ns);
        let rtsp = self.rtsp.as_mut().ok_or_else(|| {
            CoreError::Unsupported(
                "cannot send playback progress before AirPlay 2 signaling is active".to_string(),
            )
        })?;
        rtsp.advance_now_ns(now_ns);
        rtsp.set_progress(progress, rtp_time)?;
        while let Some(out) = rtsp.poll_output() {
            self.out_queue.push_back(out);
        }
        Ok(())
    }

    /// Convenience wrapper computing [`PlaybackProgress`] from MPRIS-style microsecond track
    /// position and duration using the active negotiated audio sample rate and RTP playhead.
    pub fn set_playback_progress_us(
        &mut self,
        now_ns: TimestampNs,
        position_us: u64,
        length_us: u64,
    ) -> Result<(), CoreError> {
        let rtp_time = self.current_rtp(now_ns);
        let sample_rate = self.audio_sample_rate();
        let progress = PlaybackProgress::from_position_and_length_us(
            rtp_time,
            position_us,
            length_us,
            sample_rate,
        );
        self.set_playback_progress(now_ns, progress)
    }

    /// Forces automatic fallback from PTP to AirPlay 2 NTP timing (`20`-byte `0xD4` `TimeAnnounce` +
    /// `ChannelId::TimingUdp` `0xD2`/`0xD3` responder) when local PTP UDP port bind or clock sync
    /// fails. Returns `false` if `TimingProtocolPreference::PtpOnly` is configured or session is closed.
    pub fn fallback_to_ntp(&mut self, now_ns: TimestampNs, reason: TimingFallbackReason) -> bool {
        if self.cfg.timing_protocol == TimingProtocolPreference::PtpOnly
            || self.tearing_down
            || matches!(self.phase, SessionPhase::Closed)
        {
            return false;
        }
        self.ptp_confirm_deadline_ns = None;
        self.timing_fallback_reason = Some(reason);
        self.clock.set_sender_master(true);
        if let Some(rtsp) = self.rtsp.as_mut() {
            rtsp.mark_local_ptp_fallback_to_ntp();
            rtsp.set_timing_fallback_reason(Some(reason));
            while let Some(out) = rtsp.poll_output() {
                self.out_queue.push_back(out);
            }
        }
        let rtp = self.current_rtp(now_ns);
        if let Some(sync) = self.clock_sync.as_mut() {
            sync.force_ntp_fallback(now_ns, rtp);
        }
        self.report_timing_mode();
        self.drain_clock_datagrams();
        true
    }

    /// Returns the bound local `"timingPort"` on `ChannelId::TimingUdp` (`0` in `"PTP"` mode).
    pub fn local_timing_port(&self) -> u16 {
        self.rtsp
            .as_ref()
            .map_or(0, RtspSignalingMachine::local_timing_port)
    }

    /// Returns the receiver's advertised UDP `"timingPort"` from Phase 1 Control `SETUP` `200 OK`
    /// (`0` if omitted or in `"PTP"` mode).
    pub fn remote_timing_port(&self) -> u16 {
        self.rtsp
            .as_ref()
            .map_or(0, RtspSignalingMachine::remote_timing_port)
    }

    /// Returns the total number of `32`-byte `0xD3` NTP timing responses emitted on `TimingUdp`
    /// and `AudioControlUdp`.
    pub fn ntp_timing_responses_sent(&self) -> u64 {
        self.rtsp
            .as_ref()
            .map_or(0, RtspSignalingMachine::ntp_timing_responses_sent)
            .saturating_add(self.audio_ctrl_ntp_responses_sent)
    }

    /// Returns the locked `streamType = 110` cipher mode once the video channel is ready.
    pub fn negotiated_video_cipher(&self) -> Option<MirrorCipherMode> {
        self.video
            .as_ref()
            .filter(|v| v.is_ready())
            .and_then(VideoChannelMachine::active_cipher)
    }

    /// Returns the negotiated (or target pre-negotiation) lossless `streamType = 96` audio wire format.
    pub fn negotiated_audio_codec(&self) -> RealtimeAudioFormat {
        self.audio_framer
            .as_ref()
            .map(AudioFramer::wire_format)
            .or_else(|| {
                self.rtsp
                    .as_ref()
                    .map(RtspSignalingMachine::negotiated_audio_codec)
            })
            .unwrap_or_else(|| {
                self.cfg
                    .preferred_audio_format
                    .unwrap_or_else(|| self.cfg.device.preferred_realtime_audio_format())
            })
    }

    /// Returns the active negotiated `streamType = 96` audio sample rate (`48,000 Hz` or `44,100 Hz`).
    pub fn audio_sample_rate(&self) -> u32 {
        self.negotiated_audio_codec().sample_rate()
    }

    /// Returns the receiver-advertised `arrivalToRenderLatencyMs` from Phase 2 Audio `SETUP` `200 OK`,
    /// if reported (e.g., `27 ms` in Mirror Display vs `108 ms` in Audio-Only on Apple TV).
    pub fn arrival_to_render_latency_ms(&self) -> Option<u32> {
        self.rtsp
            .as_ref()
            .and_then(RtspSignalingMachine::audio_params)
            .and_then(|a| a.arrival_to_render_latency_ms)
    }

    /// Returns the active `TimeAnnounce` (`0xD4`/`0xD7`) audio playout lead in samples once Phase 2
    /// audio negotiation completes.
    pub fn audio_playout_lead_samples(&self) -> Option<u32> {
        self.clock_sync
            .as_ref()
            .map(ClockSyncMachine::playout_lead_samples)
    }

    /// Returns the exact nanosecond duration of one `352`-sample audio frame at the negotiated rate
    /// (`7,333,333 ns` at `48,000 Hz`; `7,981,859 ns` at `44,100 Hz`).
    pub fn audio_frame_duration_ns(&self) -> u64 {
        self.negotiated_audio_codec().frame_duration_ns()
    }

    pub fn rtsp(&self) -> Option<&RtspSignalingMachine> {
        self.rtsp.as_ref()
    }

    pub fn video(&self) -> Option<&VideoChannelMachine> {
        self.video.as_ref()
    }

    pub fn clock_sync(&self) -> Option<&ClockSyncMachine> {
        self.clock_sync.as_ref()
    }

    pub fn audio_stats(&self) -> AudioSenderStats {
        self.audio_framer
            .as_ref()
            .map(AudioFramer::stats)
            .unwrap_or_default()
    }

    pub fn video_stats(&self) -> VideoSenderStats {
        self.video
            .as_ref()
            .map(VideoChannelMachine::stats)
            .unwrap_or_default()
    }

    /// Updates the encoded source dimensions carried in subsequent `0x01` `CodecData` headers.
    pub fn set_source_dimensions(&mut self, width: u32, height: u32) {
        if width > 0 {
            self.cfg.source_width = width;
        }
        if height > 0 {
            self.cfg.source_height = height;
        }
        if let Some(video) = self.video.as_mut() {
            video.set_source_dimensions(width, height);
        }
    }

    /// Maps a capture `pts_ns` into the live `[now_ns - 500 ms, now_ns + 50 ms]` session window,
    /// falling back to `now_ns` when `pts_ns == 0` or outside the window.
    #[inline]
    pub fn effective_video_ns(now_ns: TimestampNs, pts_ns: u64) -> TimestampNs {
        VideoChannelMachine::effective_video_ns(now_ns, pts_ns)
    }

    /// Frames an explicit `0x01` `CodecData` (`avcC`) record on the ready video channel.
    pub fn send_codec_data(
        &mut self,
        now_ns: TimestampNs,
        avcc_record: &[u8],
    ) -> Result<(), CoreError> {
        let video = self.ready_video_mut()?;
        video.send_codec_data(now_ns, avcc_record)?;
        self.drain_video_outputs();
        Ok(())
    }

    /// Frames an explicit `0x01` `CodecData` (`avcC`) record stamped with the resolved video
    /// presentation timestamp for `(now_ns, pts_ns)` (`[now_ns - 500 ms, now_ns + 50 ms]` window),
    /// caching `pending_codec_ntp` so the immediately following paired `IDR` frame carries the
    /// identical `network_time`.
    pub fn send_codec_data_for_pts(
        &mut self,
        now_ns: TimestampNs,
        pts_ns: u64,
        avcc_record: &[u8],
    ) -> Result<(), CoreError> {
        let video = self.ready_video_mut()?;
        video.send_codec_data_for_pts(now_ns, pts_ns, avcc_record)?;
        self.drain_video_outputs();
        Ok(())
    }

    /// Frames a zero-length `0x02` video heartbeat on the ready video channel.
    pub fn send_video_heartbeat(&mut self, now_ns: TimestampNs) -> Result<(), CoreError> {
        let video = self.ready_video_mut()?;
        video.send_heartbeat(now_ns)?;
        self.drain_video_outputs();
        Ok(())
    }

    /// Notifies the active audio framer that `dropped_frames` real-time 352-sample capture frames
    /// were discarded upstream (e.g. `trim_oldest_keeping`), advancing `rtp_ts` by
    /// `dropped_frames * 352`, clearing RFC 2198 RED history, and advancing
    /// `last_audio_enqueue_ns` by the dropped duration so surviving contiguous frames in
    /// `audio_ring` never trigger a false `had_idle_gap > 150 ms` `0x90` reset or duplicate RTP jump.
    pub fn notify_audio_frames_dropped(&mut self, dropped_frames: usize) {
        if dropped_frames == 0 {
            return;
        }
        let mut advanced = false;
        if let Some(framer) = self.audio_framer.as_mut() {
            if framer.stats().packets_sent > 0 {
                framer.advance_rtp_for_dropped_frames(dropped_frames);
                advanced = true;
            }
        }
        if advanced {
            if let Some(prev_ns) = self.last_audio_enqueue_ns {
                let sr = self.audio_sample_rate().max(1) as u128;
                let dropped_ns =
                    ((dropped_frames as u128) * (ALAC_SAMPLES_PER_FRAME as u128) * 1_000_000_000)
                        / sr;
                self.last_audio_enqueue_ns =
                    Some(prev_ns.saturating_add(dropped_ns.min(u64::MAX as u128) as u64));
            }
        }
    }

    fn ready_video_mut(&mut self) -> Result<&mut VideoChannelMachine, CoreError> {
        if self.cfg.stream_mode.is_audio_only() {
            return Err(CoreError::Unsupported(
                "cannot send video frames in AudioOnly AirPlay 2 session mode".to_string(),
            ));
        }
        match self.video.as_mut() {
            Some(v) if v.is_ready() => Ok(v),
            _ => Err(CoreError::Unsupported(
                "ThrowBeam session video channel is not ready".to_string(),
            )),
        }
    }

    fn drain_video_outputs(&mut self) {
        if let Some(video) = self.video.as_mut() {
            while let Some(out) = video.poll_output() {
                self.out_queue.push_back(out);
            }
        }
    }

    fn start_auth(
        &mut self,
        now_ns: TimestampNs,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        if self.cfg.require_paired && self.cfg.auth.is_unauthenticated_transient() {
            self.phase = SessionPhase::Closed;
            self.out_queue.push_back(ProtocolOutput::CloseChannel {
                channel: ChannelId::ControlTcp,
            });
            return Err(CoreError::PairingFailed(
                "verified Ed25519 pairing is required (require_paired=true); refusing unauthenticated transient PIN 3939"
                    .to_string(),
            ));
        }
        match &self.cfg.auth {
            AirPlay2Auth::PairedCredential(cred) => {
                let cred = cred.clone();
                self.start_pair_verify(now_ns, cred, rng)
            }
            AirPlay2Auth::TransientPin3939 => {
                self.start_pair_setup(PairSetupMode::TransientPin3939, now_ns, rng)
            }
            AirPlay2Auth::InteractiveOnScreenPin => {
                self.start_pair_setup(PairSetupMode::InteractiveOnScreenPin, now_ns, rng)
            }
            AirPlay2Auth::ExplicitPin(pin) => {
                let pin = pin.clone();
                self.start_pair_setup(PairSetupMode::ExplicitPin(pin), now_ns, rng)
            }
        }
    }

    /// Minimum per-step Pair-Verify (`V1`–`V4`) timeout (`10.0 s`) so slow third-party TVs
    /// and post-fallback reconnects are not prematurely cut off at the `6.0 s` RTSP step floor.
    const PAIR_VERIFY_MIN_STEP_TIMEOUT_NS: TimestampNs = 10_000_000_000;

    fn pair_verify_step_timeout_ns(&self) -> TimestampNs {
        self.cfg
            .rtsp_step_timeout_ns
            .unwrap_or(RTSP_HANDSHAKE_STEP_TIMEOUT_NS)
            .max(Self::PAIR_VERIFY_MIN_STEP_TIMEOUT_NS)
    }

    fn start_pair_verify(
        &mut self,
        now_ns: TimestampNs,
        cred: DeviceCredential,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        let mut machine = PairVerifyMachine::new(self.cfg.host_header(), cred);
        machine.start(rng)?;
        while let Some(tx) = machine.poll_tx() {
            self.out_queue.push_back(ProtocolOutput::SendTcp {
                channel: ChannelId::ControlTcp,
                bytes: tx,
            });
        }
        self.pair_verify_deadline_ns =
            Some(now_ns.saturating_add(self.pair_verify_step_timeout_ns()));
        self.phase = SessionPhase::PairVerify(Box::new(machine));
        Ok(())
    }

    fn start_pair_setup(
        &mut self,
        mode: PairSetupMode,
        now_ns: TimestampNs,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        let include_acl =
            self.cfg.include_screen_capture_acl && self.cfg.stream_mode.includes_video();
        let mut machine = PairSetupMachine::new(
            self.cfg.host_header(),
            mode,
            include_acl,
            self.cfg.paired_at_unix,
        );
        machine.start(now_ns, rng)?;
        self.phase = SessionPhase::PairSetup(Box::new(machine));
        self.drain_pair_setup(now_ns, rng)
    }

    fn drain_pair_setup(
        &mut self,
        now_ns: TimestampNs,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        let mut completed = None;
        if let SessionPhase::PairSetup(machine) = &mut self.phase {
            while let Some(tx) = machine.poll_tx() {
                self.out_queue.push_back(ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes: tx,
                });
            }
            while let Some(ev) = machine.poll_event() {
                match ev {
                    PairSetupEvent::PinRequired => {
                        self.out_queue
                            .push_back(ProtocolOutput::Event(SessionEvent::PinRequired));
                    }
                    PairSetupEvent::Completed(outcome) => completed = Some(outcome),
                }
            }
        }

        match completed {
            Some(PairSetupMachineOutcome::Paired(cred)) => {
                self.out_queue
                    .push_back(ProtocolOutput::Event(SessionEvent::Paired(cred.clone())));
                self.out_queue.push_back(ProtocolOutput::CloseChannel {
                    channel: ChannelId::ControlTcp,
                });
                if self.cfg.pair_only {
                    self.out_queue
                        .push_back(ProtocolOutput::Event(SessionEvent::Torndown));
                    self.phase = SessionPhase::Closed;
                } else {
                    // Long-term credentials established: reconnect and run Pair-Verify V1-V4.
                    self.out_queue.push_back(ProtocolOutput::ConnectTcp {
                        channel: ChannelId::ControlTcp,
                        port: self.cfg.device.port,
                    });
                    self.phase = SessionPhase::AwaitingVerifyReconnect(cred);
                }
                Ok(())
            }
            Some(PairSetupMachineOutcome::Transient {
                mut shared_secret,
                mut write_key,
                mut read_key,
                trailing_rx_bytes,
            }) => {
                if self.cfg.require_paired {
                    shared_secret.zeroize();
                    write_key.zeroize();
                    read_key.zeroize();
                    self.phase = SessionPhase::Closed;
                    self.out_queue.push_back(ProtocolOutput::CloseChannel {
                        channel: ChannelId::ControlTcp,
                    });
                    return Err(CoreError::PairingFailed(
                        "verified Ed25519 pairing is required (require_paired=true); refusing transient session upgrade"
                            .to_string(),
                    ));
                }
                if self.cfg.pair_only {
                    shared_secret.zeroize();
                    write_key.zeroize();
                    read_key.zeroize();
                    self.out_queue.push_back(ProtocolOutput::CloseChannel {
                        channel: ChannelId::ControlTcp,
                    });
                    self.out_queue
                        .push_back(ProtocolOutput::Event(SessionEvent::Torndown));
                    self.phase = SessionPhase::Closed;
                    Ok(())
                } else {
                    let res = self.begin_signaling(
                        now_ns,
                        SessionAuthMode::TransientPin3939,
                        shared_secret,
                        &write_key,
                        &read_key,
                        &trailing_rx_bytes,
                        rng,
                    );
                    write_key.zeroize();
                    read_key.zeroize();
                    res
                }
            }
            None => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_signaling(
        &mut self,
        now_ns: TimestampNs,
        auth_mode: SessionAuthMode,
        shared_secret: Vec<u8>,
        write_key: &[u8; 32],
        read_key: &[u8; 32],
        trailing_rx_bytes: &[u8],
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        self.auth_mode = Some(auth_mode);
        self.out_queue
            .push_back(ProtocolOutput::Event(SessionEvent::AuthModeEstablished(
                auth_mode,
            )));
        let hap_control = HapCodec::new(write_key, read_key);
        let mut rtsp = RtspSignalingMachine::new(
            hap_control,
            shared_secret.clone(),
            self.cfg.device.id.clone(),
            self.cfg.host_header(),
            self.cfg.device.features.supports_ptp(),
            self.local_ipv4,
            Arc::clone(&self.clock),
            rng,
        )?;
        let receiver_lacks_ptp = !self.cfg.device.features.supports_ptp();
        let pre_fallback_to_ntp = matches!(
            self.timing_fallback_reason,
            Some(
                TimingFallbackReason::ReceiverRejectedPtpSetup { .. }
                    | TimingFallbackReason::LocalPtpSyncFailed
            )
        ) && self.cfg.timing_protocol
            != TimingProtocolPreference::PtpOnly;
        let effective_timing_pref = if pre_fallback_to_ntp {
            rtsp.set_timing_fallback_reason(self.timing_fallback_reason);
            TimingProtocolPreference::NtpOnly
        } else {
            match self.cfg.timing_protocol {
                TimingProtocolPreference::PtpWithNtpFallback if receiver_lacks_ptp => {
                    self.timing_fallback_reason = Some(TimingFallbackReason::ReceiverLacksPtp);
                    rtsp.set_timing_fallback_reason(Some(TimingFallbackReason::ReceiverLacksPtp));
                    TimingProtocolPreference::NtpOnly
                }
                other => other,
            }
        };
        rtsp.set_timing_preference(effective_timing_pref);
        rtsp.set_stream_mode(self.cfg.stream_mode);
        if let Some(step_timeout_ns) = self.cfg.rtsp_step_timeout_ns {
            rtsp.set_handshake_step_timeout_ns(step_timeout_ns);
        }
        rtsp.set_keep_alive_send_stats_as_body(self.cfg.device.keep_alive_send_stats_as_body);
        let preferred_audio = self
            .cfg
            .preferred_audio_format
            .unwrap_or_else(|| self.cfg.device.preferred_realtime_audio_format());
        rtsp.set_preferred_audio_format(preferred_audio);
        rtsp.start_at(now_ns)?;
        rtsp.feed_initial_control_ciphertext(now_ns, trailing_rx_bytes, rng)?;

        self.video = if self.cfg.stream_mode.includes_video() {
            Some(VideoChannelMachine::new(
                Arc::clone(&self.clock),
                shared_secret,
                self.cfg.preferred_video_cipher,
                self.cfg.source_width,
                self.cfg.source_height,
            ))
        } else {
            None
        };
        self.rtsp = Some(rtsp);
        self.phase = SessionPhase::Signaling;
        self.pump(now_ns, rng)
    }

    fn on_control_bytes(
        &mut self,
        now_ns: TimestampNs,
        data: &[u8],
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        let mut verify_outcome = None;
        match &mut self.phase {
            SessionPhase::PairSetup(machine) => {
                machine.handle_rx(now_ns, data, rng)?;
                self.drain_pair_setup(now_ns, rng)?;
            }
            SessionPhase::PairVerify(machine) => {
                let outcome = match machine.handle_rx(data) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        // Hard-block any silent downgrade to transient PIN 3939 when a paired
                        // credential is supplied and rejected or fails Ed25519 verification.
                        self.pair_verify_deadline_ns = None;
                        self.phase = SessionPhase::Closed;
                        self.out_queue.push_back(ProtocolOutput::CloseChannel {
                            channel: ChannelId::ControlTcp,
                        });
                        return Err(err);
                    }
                };
                let mut sent_tx = false;
                while let Some(tx) = machine.poll_tx() {
                    sent_tx = true;
                    self.out_queue.push_back(ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes: tx,
                    });
                }
                if outcome.is_some() {
                    self.pair_verify_deadline_ns = None;
                } else if sent_tx {
                    self.pair_verify_deadline_ns =
                        Some(now_ns.saturating_add(self.pair_verify_step_timeout_ns()));
                }
                verify_outcome = outcome;
            }
            SessionPhase::Signaling => {
                if let Some(rtsp) = self.rtsp.as_mut() {
                    rtsp.handle_input(
                        now_ns,
                        ProtocolInput::TcpBytes {
                            channel: ChannelId::ControlTcp,
                            data,
                        },
                        rng,
                    )?;
                }
                self.pump(now_ns, rng)?;
            }
            SessionPhase::AwaitingControlConnect
            | SessionPhase::AwaitingVerifyReconnect(_)
            | SessionPhase::Closed => {}
        }

        if let Some(outcome) = verify_outcome {
            self.begin_signaling(
                now_ns,
                SessionAuthMode::VerifiedEd25519,
                outcome.verify.shared_secret.to_vec(),
                &outcome.verify.write_key,
                &outcome.verify.read_key,
                &outcome.trailing_rx_bytes,
                rng,
            )?;
        }
        Ok(())
    }

    fn audio_ports(&self) -> (u16, u16) {
        self.rtsp
            .as_ref()
            .and_then(RtspSignalingMachine::audio_params)
            .map_or((0, 0), |a| (a.data_port, a.control_port))
    }

    fn streaming_ready_event(&self, video_cipher: MirrorCipherMode) -> SessionEvent {
        let (audio_data_port, audio_control_port) = self.audio_ports();
        let (event_port, video_data_port) = self.rtsp.as_ref().map_or((0, 0), |r| {
            (r.event_port(), r.video_params().map_or(0, |v| v.data_port))
        });
        SessionEvent::StreamingReady {
            video_cipher,
            event_port,
            audio_data_port,
            audio_control_port,
            video_data_port,
        }
    }

    /// Current RTP timestamp head used for `TimeAnnounce` phase locking: interpolates smoothly at
    /// the negotiated `sample_rate` (`48 kHz` or `44.1 kHz`) from the most recently framed packet's
    /// RTP timestamp (`head - 352` at `last_audio_enqueue_ns`), eliminating the `352`-sample
    /// discrete-packet bias and sawtooth while extrapolating cleanly across silence/hot-swap gaps.
    fn current_rtp(&self, now_ns: TimestampNs) -> u32 {
        let sr = self.audio_sample_rate().max(1);
        match self.audio_framer.as_ref() {
            Some(framer) if framer.stats().packets_sent > 0 => {
                let last_pkt_rtp = framer
                    .current_rtp_timestamp()
                    .wrapping_sub(ALAC_SAMPLES_PER_FRAME);
                if let Some(prev_ns) = self.last_audio_enqueue_ns {
                    let elapsed_ns = now_ns.saturating_sub(prev_ns);
                    let interp_samples =
                        ((elapsed_ns as u128) * (sr as u128) / 1_000_000_000) as u32;
                    return last_pkt_rtp.wrapping_add(interp_samples);
                }
                last_pkt_rtp
            }
            _ => {
                let elapsed = now_ns.saturating_sub(self.clock_start_ns) as u128;
                let samples = (elapsed * (sr as u128) / 1_000_000_000) as u32;
                sr.wrapping_add(samples)
            }
        }
    }

    fn maybe_start_audio_and_clock(&mut self, now_ns: TimestampNs) -> bool {
        if self.clock_sync.is_some() || self.tearing_down {
            return false;
        }
        let Some(rtsp) = self.rtsp.as_ref() else {
            return false;
        };
        let Some((audio_key, audio_format, redundant_audio, arrival_to_render_latency_ms)) =
            rtsp.audio_params().map(|a| {
                (
                    a.audio_key,
                    a.audio_format,
                    a.redundant_audio,
                    a.arrival_to_render_latency_ms,
                )
            })
        else {
            return false;
        };
        let (negotiated_ptp, clock_id, _ptp_clock_list_empty) = rtsp.ptp_negotiation_info();
        if let Some(reason) = rtsp.timing_fallback_reason() {
            let preserve_explicit_fallback = matches!(
                self.timing_fallback_reason,
                Some(
                    TimingFallbackReason::ReceiverRejectedPtpSetup { .. }
                        | TimingFallbackReason::LocalPtpSyncFailed
                )
            ) && matches!(
                reason,
                TimingFallbackReason::PrimaryConfigured | TimingFallbackReason::ReceiverLacksPtp
            );
            if !preserve_explicit_fallback {
                self.timing_fallback_reason = Some(reason);
            }
        }
        let sr = audio_format.sample_rate();
        let initial_rtp = audio_format.initial_rtp_timestamp();
        let lead_samples = compute_playout_lead_samples(
            sr,
            self.cfg.stream_mode.is_audio_only(),
            arrival_to_render_latency_ms,
        );

        self.audio_framer = Some(
            AudioFramer::with_format(&audio_key, self.cfg.apply_tv_loudness_gain, audio_format)
                .with_redundant_audio(redundant_audio),
        );
        // Whenever Phase 1 Control SETUP succeeded with `"timingProtocol": "PTP"`, keep emitting
        // 28-byte `0xD7` PTP TimeAnnounce packets continuously even when `ClockID == 0`
        // (`tvOS 27.2+` port-override mode). Reserve `0xD4` (`TimingMode::Ntp` / `NtpFallback`)
        // strictly for sessions that negotiated `"timingProtocol": "NTP"`.
        let mut sync = ClockSyncMachine::with_sample_rate_and_lead(
            Arc::clone(&self.clock),
            negotiated_ptp,
            clock_id,
            sr,
            lead_samples,
        );
        let fell_back_from_ptp = matches!(
            self.timing_fallback_reason,
            Some(
                TimingFallbackReason::ReceiverRejectedPtpSetup { .. }
                    | TimingFallbackReason::LocalPtpSyncFailed
            )
        ) || (self.cfg.timing_protocol
            == TimingProtocolPreference::PtpWithNtpFallback
            && self.cfg.device.features.supports_ptp());
        if !negotiated_ptp && fell_back_from_ptp {
            // Receiver rejected/downgraded Phase 1 "timingProtocol": "PTP" or local PTP
            // synchronization failed before Phase 2 completed -> record `TimingMode::NtpFallback`.
            sync.force_ntp_fallback(now_ns, initial_rtp);
        }
        if negotiated_ptp && clock_id == 0 {
            if let Some(confirm_ns) = self.cfg.ptp_confirm_timeout_ns {
                self.ptp_confirm_deadline_ns = Some(now_ns.saturating_add(confirm_ns));
            }
        } else {
            self.ptp_confirm_deadline_ns = None;
        }
        self.clock_start_ns = now_ns;
        sync.start(now_ns, initial_rtp);
        self.clock_sync = Some(sync);
        true
    }

    fn report_timing_mode(&mut self) {
        if let Some(sync) = self.clock_sync.as_ref() {
            let mode = sync.mode();
            let clock_id = self.clock.timeline_id();
            if self.reported_timing != Some((mode, clock_id)) {
                self.reported_timing = Some((mode, clock_id));
                self.out_queue
                    .push_back(ProtocolOutput::Event(SessionEvent::TimingNegotiated {
                        mode,
                        clock_id,
                    }));
            }
        }
    }

    fn drain_clock_datagrams(&mut self) {
        let (_, control_port) = self.audio_ports();
        if let Some(sync) = self.clock_sync.as_mut() {
            while let Some(datagram) = sync.poll_datagram() {
                if control_port > 0 {
                    self.out_queue.push_back(ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        port: control_port,
                        bytes: datagram,
                    });
                }
            }
        }
    }

    /// Propagates outputs and cross-machine side effects until quiescent.
    fn pump(&mut self, now_ns: TimestampNs, rng: &mut dyn RngSource) -> Result<(), CoreError> {
        for _ in 0..32 {
            let mut progressed = false;

            // 1. RTSP outputs
            if let Some(rtsp) = self.rtsp.as_mut() {
                while let Some(out) = rtsp.poll_output() {
                    progressed = true;
                    if matches!(out, ProtocolOutput::Event(SessionEvent::Torndown)) {
                        self.out_queue.push_back(ProtocolOutput::CloseChannel {
                            channel: ChannelId::AudioDataUdp,
                        });
                        self.out_queue.push_back(ProtocolOutput::CloseChannel {
                            channel: ChannelId::AudioControlUdp,
                        });
                        self.phase = SessionPhase::Closed;
                        self.streaming_ready = false;
                    }
                    self.out_queue.push_back(out);
                }
            }

            // 2. Phase 2 audio negotiated -> AudioFramer + ClockSyncMachine
            if self.maybe_start_audio_and_clock(now_ns) {
                progressed = true;
            }

            // 3. EventTcp updateTimingPeerInfo ClockID -> confirm PTP
            if let (Some(rtsp), Some(sync)) = (self.rtsp.as_mut(), self.clock_sync.as_mut()) {
                if let Some(clock_id) = rtsp.take_updated_clock_id() {
                    if sync.on_clock_id_updated(clock_id) {
                        self.ptp_confirm_deadline_ns = None;
                    }
                }
            }
            self.report_timing_mode();
            self.drain_clock_datagrams();

            // 4. Signaling reached Streaming -> start VideoTcp cipher probe (VideoAndAudio) or
            //    immediately emit StreamingReady with video_data_port = 0 (AudioOnly).
            let signaling_ready = self
                .rtsp
                .as_mut()
                .is_some_and(RtspSignalingMachine::take_signaling_ready);
            if signaling_ready && !self.tearing_down {
                if self.cfg.stream_mode.includes_video() {
                    let params = self
                        .rtsp
                        .as_ref()
                        .and_then(RtspSignalingMachine::video_params)
                        .map(|v| (v.data_port, v.stream_conn_id));
                    if let (Some((data_port, conn_id)), Some(video)) = (params, self.video.as_mut())
                    {
                        video.begin_attempt(data_port, conn_id)?;
                    }
                } else {
                    self.streaming_ready = true;
                    let ev = self.streaming_ready_event(MirrorCipherMode::Unencrypted);
                    self.out_queue.push_back(ProtocolOutput::Event(ev));
                }
                progressed = true;
            }

            // 5. Video outputs, cipher reprobe requests, and readiness
            let mut reprobe = false;
            let mut ready_mode = None;
            if let Some(video) = self.video.as_mut() {
                while let Some(out) = video.poll_output() {
                    progressed = true;
                    self.out_queue.push_back(out);
                }
                reprobe = video.take_reprobe_requested();
                ready_mode = video.take_ready_notified();
            }
            if reprobe && !self.tearing_down {
                if let Some(rtsp) = self.rtsp.as_mut() {
                    rtsp.advance_now_ns(now_ns);
                    rtsp.request_video_reprobe(rng)?;
                }
                progressed = true;
            }
            if let Some(mode) = ready_mode {
                if !self.tearing_down {
                    self.streaming_ready = true;
                    let ev = self.streaming_ready_event(mode);
                    self.out_queue.push_back(ProtocolOutput::Event(ev));
                }
                progressed = true;
            }

            if !progressed {
                break;
            }
        }
        Ok(())
    }

    fn enqueue_audio(
        &mut self,
        now_ns: TimestampNs,
        payload: &[u8],
        is_pcm_s16le: bool,
    ) -> Result<(), CoreError> {
        let now_ns = self
            .last_audio_enqueue_ns
            .map_or(now_ns, |prev| now_ns.max(prev));
        let (data_port, _) = self.audio_ports();
        let expected_rtp = self
            .clock_sync
            .as_ref()
            .and_then(|s| s.expected_rtp_at(now_ns));
        let prev_audio_ns = self.last_audio_enqueue_ns;
        let framer = self.audio_framer.as_mut().ok_or_else(|| {
            CoreError::Unsupported(
                "ThrowBeam session audio stream (streamType = 96) is not negotiated yet"
                    .to_string(),
            )
        })?;
        if data_port == 0 {
            return Err(CoreError::Unsupported(
                "receiver did not negotiate a non-zero audio dataPort".to_string(),
            ));
        }
        let is_first_audio = framer.stats().packets_sent == 0;
        let had_idle_gap = prev_audio_ns
            .map(|prev| now_ns.saturating_sub(prev) > 150_000_000)
            .unwrap_or(false);

        // Align AudioFramer's RTP timestamp to the active monotonic ClockSync timeline ONLY on
        // stream startup (`is_first_audio`) or after a genuine idle/hot-swap gap (`> 150 ms`).
        // While continuous audio is flowing (`gap <= 150 ms`), consecutive PCM/ALAC quanta MUST
        // advance `rtp_ts` by exact `+352` samples (`notify_audio_frames_dropped` handles ring
        // trims), and `ClockSyncMachine`'s α-β PI tracker smoothly follows hardware crystal skew
        // without mid-stream `0x90` resets or RTP timestamp discontinuities.
        if is_first_audio || had_idle_gap {
            if let Some(exp) = expected_rtp {
                let cur = framer.current_rtp_timestamp();
                let signed_delta = exp.wrapping_sub(cur) as i32;
                let max_ahead_samples = (framer.sample_rate() as i32) / 20;
                if !(-max_ahead_samples..=0).contains(&signed_delta) {
                    framer.resync_rtp_timestamp(exp);
                }
            }
        }

        let pre_rtp = framer.current_rtp_timestamp();
        let packet = if is_pcm_s16le {
            framer.frame_pcm_s16le(payload)?
        } else {
            framer.frame_alac_payload(payload)?
        };
        self.last_audio_enqueue_ns = Some(now_ns);

        if is_first_audio || had_idle_gap {
            if let Some(sync) = self.clock_sync.as_mut() {
                sync.reset_anchor(now_ns, pre_rtp);
            }
            self.drain_clock_datagrams();
        }
        self.out_queue.push_back(ProtocolOutput::SendUdp {
            channel: ChannelId::AudioDataUdp,
            port: data_port,
            bytes: packet,
        });
        Ok(())
    }

    fn on_audio_control_datagram(&mut self, now_ns: TimestampNs, src_port: u16, data: &[u8]) {
        // PTP TimeAnnounce / timing reply carrying a non-zero receiver ClockID confirms PTP
        // (strictly gated off in `"NTP"` master mode so `timeline_id` stays `0`).
        if data.len() >= PTP_SYNC_PACKET_LEN && data.get(1) == Some(&PTP_PAYLOAD_TYPE) {
            if !self.clock.is_sender_master() {
                if let Ok(pkt) = unpack_ptp_time_announce(data) {
                    if let Some(sync) = self.clock_sync.as_mut() {
                        if sync.on_clock_id_updated(pkt.timeline_id) {
                            self.ptp_confirm_deadline_ns = None;
                        }
                    }
                }
                self.report_timing_mode();
            }
            return;
        }

        let (_, control_port) = self.audio_ports();

        // Answer incoming 32-byte AirPlay NTP timing requests (`0xD2` / `0x52`) with `0xD3`
        // directly back to the probing peer's UDP `src_port` (falling back to `control_port`
        // only when `src_port == 0`), ensuring strictly monotonic `rx_ntp < tx_ntp` (`T3 >= T2 + 1`).
        if data.len() == NTP_TIMING_PACKET_LEN
            && (data[0] & 0xC0) == 0x80
            && matches!(data[1], 0xD2 | 0x52)
        {
            let reset_window = self
                .audio_ctrl_ntp_window_start_ns
                .is_none_or(|start| now_ns.saturating_sub(start) >= 1_000_000_000);
            if reset_window {
                self.audio_ctrl_ntp_window_start_ns = Some(now_ns);
                self.audio_ctrl_ntp_in_window = 0;
            }
            if self.audio_ctrl_ntp_in_window >= MAX_NTP_RESPONSES_PER_SEC {
                return;
            }
            let rx_ntp = self.clock.now_ntp_compact_at(now_ns);
            let tx_ntp = self
                .clock
                .now_ntp_compact_at(now_ns)
                .max(rx_ntp.saturating_add(1));
            if let Some(reply) =
                crate::airplay2::ptp::pack_ntp_timing_response(data, rx_ntp, tx_ntp)
            {
                let target_port = if src_port > 0 { src_port } else { control_port };
                if target_port > 0 {
                    self.audio_ctrl_ntp_in_window = self.audio_ctrl_ntp_in_window.saturating_add(1);
                    self.audio_ctrl_ntp_responses_sent =
                        self.audio_ctrl_ntp_responses_sent.saturating_add(1);
                    self.out_queue.push_back(ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        port: target_port,
                        bytes: reply.to_vec(),
                    });
                }
                return;
            }
        }

        if let Some(framer) = self.audio_framer.as_mut() {
            for resend in framer.handle_nack_datagram_at(now_ns, data) {
                if control_port > 0 {
                    self.out_queue.push_back(ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        port: control_port,
                        bytes: resend,
                    });
                }
            }
        }
    }

    fn start_teardown(
        &mut self,
        now_ns: TimestampNs,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        if self.tearing_down || matches!(self.phase, SessionPhase::Closed) {
            return Ok(());
        }
        self.tearing_down = true;
        self.streaming_ready = false;
        if matches!(self.phase, SessionPhase::Signaling) {
            if let Some(video) = self.video.as_mut() {
                video.handle_input(now_ns, ProtocolInput::RequestTeardown, rng)?;
            }
            if let Some(rtsp) = self.rtsp.as_mut() {
                rtsp.advance_now_ns(now_ns);
                rtsp.start_teardown()?;
            }
            self.pump(now_ns, rng)
        } else {
            self.out_queue.push_back(ProtocolOutput::CloseChannel {
                channel: ChannelId::ControlTcp,
            });
            self.out_queue
                .push_back(ProtocolOutput::Event(SessionEvent::Torndown));
            self.phase = SessionPhase::Closed;
            Ok(())
        }
    }
}

fn min_deadline(a: Option<TimestampNs>, b: Option<TimestampNs>) -> Option<TimestampNs> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

impl SansIoProtocol for AirPlay2Session {
    fn handle_input(
        &mut self,
        now_ns: TimestampNs,
        input: ProtocolInput<'_>,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        match input {
            ProtocolInput::TcpConnected {
                channel: ChannelId::ControlTcp,
                local_ip,
            } => {
                if local_ip.is_some() {
                    self.local_ipv4 = local_ip;
                }
                match &self.phase {
                    SessionPhase::AwaitingControlConnect => self.start_auth(now_ns, rng)?,
                    SessionPhase::AwaitingVerifyReconnect(cred) => {
                        let cred = cred.clone();
                        self.start_pair_verify(now_ns, cred, rng)?;
                    }
                    _ => {}
                }
            }
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data,
            } => self.on_control_bytes(now_ns, data, rng)?,
            ProtocolInput::TcpClosed {
                channel: ChannelId::ControlTcp,
            } => {
                let expected = self.tearing_down
                    || matches!(
                        self.phase,
                        SessionPhase::Closed | SessionPhase::AwaitingVerifyReconnect(_)
                    );
                if !expected {
                    self.phase = SessionPhase::Closed;
                    self.streaming_ready = false;
                    return Err(CoreError::Network(
                        "receiver closed the RTSP control channel".to_string(),
                    ));
                }
            }
            ProtocolInput::UserPin(pin) => {
                let SessionPhase::PairSetup(machine) = &mut self.phase else {
                    return Err(CoreError::Unsupported(
                        "UserPin supplied while no Pair-Setup PIN is pending".to_string(),
                    ));
                };
                machine.supply_pin(now_ns, &pin, rng)?;
                self.drain_pair_setup(now_ns, rng)?;
            }
            ProtocolInput::TcpConnected {
                channel: ChannelId::VideoTcp,
                local_ip,
            } => {
                if let Some(video) = self.video.as_mut() {
                    video.handle_input(
                        now_ns,
                        ProtocolInput::TcpConnected {
                            channel: ChannelId::VideoTcp,
                            local_ip,
                        },
                        rng,
                    )?;
                }
                self.pump(now_ns, rng)?;
            }
            ProtocolInput::TcpClosed {
                channel: ChannelId::VideoTcp,
            } => {
                if !self.tearing_down {
                    if let Some(video) = self.video.as_mut() {
                        video.handle_input(
                            now_ns,
                            ProtocolInput::TcpClosed {
                                channel: ChannelId::VideoTcp,
                            },
                            rng,
                        )?;
                    }
                    self.pump(now_ns, rng)?;
                }
            }
            ProtocolInput::EnqueueVideoFrame {
                payload,
                is_keyframe,
                pts_ns,
                width,
                height,
            } => {
                let video = self.ready_video_mut()?;
                video.handle_input(
                    now_ns,
                    ProtocolInput::EnqueueVideoFrame {
                        payload,
                        is_keyframe,
                        pts_ns,
                        width,
                        height,
                    },
                    rng,
                )?;
                self.drain_video_outputs();
            }
            ProtocolInput::EnqueueAudioFrame {
                payload,
                is_pcm_s16le,
            } => self.enqueue_audio(now_ns, payload, is_pcm_s16le)?,
            ProtocolInput::UdpDatagram {
                channel: ChannelId::TimingUdp,
                src_port,
                data,
            } => {
                // Inbound `0xD3` reply to our outbound `0xD2` conntrack hole-punch: safely ignore
                // without erroring, bumping `last_ntp`, or incrementing `ntp_timing_responses_sent`.
                if data.len() >= 2 && matches!(data[1], NTP_TIMING_RESP_PAYLOAD_TYPE | 0x53) {
                    return Ok(());
                }
                if matches!(self.phase, SessionPhase::Signaling) {
                    if let Some(rtsp) = self.rtsp.as_mut() {
                        rtsp.handle_input(
                            now_ns,
                            ProtocolInput::UdpDatagram {
                                channel: ChannelId::TimingUdp,
                                src_port,
                                data,
                            },
                            rng,
                        )?;
                    }
                    self.pump(now_ns, rng)?;
                }
            }
            ProtocolInput::UdpDatagram {
                channel: ChannelId::AudioControlUdp,
                src_port,
                data,
            } => self.on_audio_control_datagram(now_ns, src_port, data),
            ProtocolInput::RequestTeardown => self.start_teardown(now_ns, rng)?,
            other => {
                // EventTcp connect/bytes/close, AudioControlUdp bind, and other channel events.
                if matches!(self.phase, SessionPhase::Signaling) {
                    if let Some(rtsp) = self.rtsp.as_mut() {
                        rtsp.handle_input(now_ns, other, rng)?;
                    }
                    self.pump(now_ns, rng)?;
                }
            }
        }
        Ok(())
    }

    fn poll_output(&mut self) -> Option<ProtocolOutput> {
        self.out_queue.pop_front()
    }

    fn poll_timeout(&self) -> Option<TimestampNs> {
        let mut deadline = None;
        if let SessionPhase::PairSetup(machine) = &self.phase {
            deadline = min_deadline(deadline, machine.poll_timeout());
        }
        if matches!(self.phase, SessionPhase::PairVerify(_)) {
            deadline = min_deadline(deadline, self.pair_verify_deadline_ns);
        }
        if let Some(rtsp) = self.rtsp.as_ref() {
            deadline = min_deadline(deadline, rtsp.poll_timeout());
        }
        if let Some(video) = self.video.as_ref() {
            deadline = min_deadline(deadline, video.poll_timeout());
        }
        if !self.tearing_down && !matches!(self.phase, SessionPhase::Closed) {
            if let Some(sync) = self.clock_sync.as_ref() {
                deadline = min_deadline(deadline, sync.poll_timeout());
            }
            if let Some(ptp_dl) = self.ptp_confirm_deadline_ns {
                deadline = min_deadline(deadline, Some(ptp_dl));
            }
        }
        deadline
    }

    fn handle_timeout(
        &mut self,
        now_ns: TimestampNs,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        if let SessionPhase::PairSetup(machine) = &mut self.phase {
            machine.handle_timeout(now_ns, rng)?;
            self.drain_pair_setup(now_ns, rng)?;
        }
        if matches!(self.phase, SessionPhase::PairVerify(_))
            && self.pair_verify_deadline_ns.is_some_and(|dl| now_ns >= dl)
        {
            self.pair_verify_deadline_ns = None;
            self.phase = SessionPhase::Closed;
            return Err(CoreError::Network(
                "timed out waiting for Pair-Verify response from receiver".to_string(),
            ));
        }
        let video_frames = self.video_stats().frames_sent;
        let audio_packets = self.audio_stats().packets_sent;
        if let Some(rtsp) = self.rtsp.as_mut() {
            rtsp.update_feedback_stats(video_frames, audio_packets);
            rtsp.handle_timeout(now_ns, rng)?;
        }
        if let Some(video) = self.video.as_mut() {
            video.handle_timeout(now_ns, rng)?;
        }
        if !self.tearing_down && !matches!(self.phase, SessionPhase::Closed) {
            if let Some(ptp_dl) = self.ptp_confirm_deadline_ns {
                if now_ns >= ptp_dl {
                    self.ptp_confirm_deadline_ns = None;
                    let still_unconfirmed_ptp = self.clock_sync.as_ref().is_some_and(|s| {
                        s.mode() == TimingMode::Ptp && self.clock.timeline_id() == 0
                    });
                    if still_unconfirmed_ptp {
                        self.fallback_to_ntp(now_ns, TimingFallbackReason::LocalPtpSyncFailed);
                    }
                }
            }
            let rtp = self.current_rtp(now_ns);
            if let Some(sync) = self.clock_sync.as_mut() {
                if sync.poll_timeout().is_some_and(|d| now_ns >= d) {
                    sync.handle_timeout(now_ns, rtp);
                }
            }
            self.report_timing_mode();
            self.drain_clock_datagrams();
        }
        self.pump(now_ns, rng)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::{Cursor, Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::thread;

    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    use crypto_bigint::modular::FixedMontyForm;
    use crypto_bigint::U3072;
    use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
    use sha2::{Digest, Sha512};
    use x25519_dalek::{PublicKey, StaticSecret};

    use crate::airplay2::audio::{
        decrypt_audio_packet, StereoTestToneGenerator, ALAC_SAMPLE_RATE, INITIAL_RTP_SEQ,
        INITIAL_RTP_TIMESTAMP, RAW_PCM_FRAME_BYTES, RTP_PAYLOAD_TYPE_AUDIO_RED,
        RTP_PAYLOAD_TYPE_NACK, RTP_PAYLOAD_TYPE_RESEND,
    };
    use crate::airplay2::hap::{derive_hap_control_keys, derive_hap_event_keys, hkdf_sha512_32};
    use crate::airplay2::http::{HttpByteDecoder, HttpMessage};
    use crate::airplay2::ptp::{
        pack_ptp_time_announce, unpack_ntp_time_announce, unpack_ptp_time_announce, TimingClock,
        LOW_LATENCY_PLAYOUT_LEAD_SAMPLES, NTP_PAYLOAD_TYPE, NTP_SYNC_PACKET_LEN, PTP_PAYLOAD_TYPE,
        PTP_PROBE_TIMEOUT_NS, PTP_SYNC_PACKET_LEN, SYNC_INTERVAL_NS,
    };
    use crate::airplay2::rtsp::{RtspSignalingState, FEEDBACK_INTERVAL_NS};
    use crate::airplay2::srp::{
        srp_generator_g, srp_monty_params, srp_multiplier_k, u3072_from_be_bytes, u3072_to_pad384,
        CredentialVault, SrpClient, RFC5054_3072_PRIME_BYTES, SRP_GENERATOR, SRP_USERNAME,
    };
    use crate::airplay2::tlv8::{
        decode_tlv8, encode_tlv8, screen_capture_acl_opack, TlvItem, TLV_ACL, TLV_ENCRYPTED_DATA,
        TLV_IDENTIFIER, TLV_PROOF, TLV_PUBLIC_KEY, TLV_SALT, TLV_SIGNATURE, TLV_STATE,
    };
    use crate::airplay2::video::{
        ApScreenProtocolHeader, VideoChannelState, VideoEncryptor, APPLE_TV_AVCC_TRAILER,
        FRAME_FLAG_IDR, PAYLOAD_TYPE_CODEC_DATA, PAYLOAD_TYPE_HEARTBEAT, PAYLOAD_TYPE_VIDEO,
        VIDEO_CIPHER_PROBE_TIMEOUT_NS, VIDEO_HEADER_SIZE,
    };
    use crate::bplist::{encode_bplist, parse_bplist, BplistValue};
    use crate::discovery::{AirPlayFeatures, AirPlayStatusFlags, DiscoverySource};
    use crate::hex::encode_hex;
    use crate::sans_io::DeterministicRng;
    use crate::traits::ZeroCopyBufferHandle;

    #[test]
    fn test_tlv8_fragmentation_coalescing_and_opack_acl() {
        let key_384: Vec<u8> = (0..384).map(|i| (i & 0xFF) as u8).collect();
        let acl = screen_capture_acl_opack();
        assert_eq!(acl.len(), 26);
        assert_eq!(acl[0], 0xE1);
        assert_eq!(acl[1], 0x57);
        assert_eq!(&acl[2..25], b"com.apple.ScreenCapture");
        assert_eq!(acl[25], 0x01);

        let encoded = encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 3),
            TlvItem::new(TLV_PUBLIC_KEY, key_384.clone()),
            TlvItem::new(TLV_ACL, acl.clone()),
        ]);
        // 384-byte value fragments into [0x03, 255, ...] + [0x03, 129, ...]
        assert_eq!(encoded.len(), (2 + 1) + (2 + 255 + 2 + 129) + (2 + 26));

        let decoded = decode_tlv8(&encoded).expect("decode fragmented TLV8");
        assert_eq!(decoded.get(&TLV_STATE).expect("state"), &[3]);
        assert_eq!(decoded.get(&TLV_PUBLIC_KEY).expect("pub key"), &key_384);
        assert_eq!(decoded.get(&TLV_ACL).expect("acl"), &acl);
    }

    fn test_srp_server_b(
        pin: &str,
        salt: &[u8],
        b_bytes: &[u8],
    ) -> (FixedMontyForm<{ U3072::LIMBS }>, U3072, [u8; 384]) {
        let params = srp_monty_params();
        let g = FixedMontyForm::new(&srp_generator_g(), params);
        let k = FixedMontyForm::new(&srp_multiplier_k(), params);
        let ip_hash = Sha512::digest(format!("{SRP_USERNAME}:{pin}").as_bytes());
        let mut hx = Sha512::new();
        hx.update(salt);
        hx.update(ip_hash);
        let x = u3072_from_be_bytes(&hx.finalize()).expect("x");
        let v = g.pow_bounded_exp(&x, 512);
        let b = u3072_from_be_bytes(b_bytes).expect("b");
        let gb = g.pow_bounded_exp(&b, (b_bytes.len() as u32) * 8);
        let server_b = ((k * v) + gb).retrieve();
        (v, b, u3072_to_pad384(&server_b))
    }

    fn test_srp_server_k(
        v: FixedMontyForm<{ U3072::LIMBS }>,
        b: &U3072,
        pad_a: &[u8],
        pad_b: &[u8; 384],
    ) -> [u8; 64] {
        let params = srp_monty_params();
        let mut hu = Sha512::new();
        hu.update(pad_a);
        hu.update(pad_b);
        let u = u3072_from_be_bytes(&hu.finalize()).expect("u");
        let a_monty = FixedMontyForm::new(&u3072_from_be_bytes(pad_a).expect("pad_a"), params);
        let s_srv = (a_monty * v.pow_bounded_exp(&u, 512))
            .pow_bounded_exp(b, 256)
            .retrieve();
        let digest = Sha512::digest(u3072_to_pad384(&s_srv));
        let mut out = [0u8; 64];
        out.copy_from_slice(&digest);
        out
    }

    #[test]
    fn test_rfc5054_3072_srp6a_roundtrip_and_wrong_pin_rejection() {
        let pin = "4829";
        let salt = [0x11u8; 16];
        let (v, b, pad_b) = test_srp_server_b(pin, &salt, &[0x55u8; 32]);

        // Client step
        let mut client = SrpClient::with_private_key(pin, &[0x22u8; 32]).expect("srp client");
        let pad_a = client.public_key_a();
        let client_m1 = client.step(&salt, &pad_b).expect("SRP client step");

        // Server computes S = (A * v^u)^b mod N
        let server_k = test_srp_server_k(v, &b, &pad_a, &pad_b);

        assert_eq!(
            client.session_key().expect("session key"),
            server_k.as_slice()
        );

        // Verify Apple HomeKit unpadded-g M1
        let h_n = Sha512::digest(RFC5054_3072_PRIME_BYTES);
        let h_g = Sha512::digest([SRP_GENERATOR as u8]);
        let mut h_xor = [0u8; 64];
        for i in 0..64 {
            h_xor[i] = h_n[i] ^ h_g[i];
        }
        let h_i = Sha512::digest(SRP_USERNAME.as_bytes());
        let mut hm1 = Sha512::new();
        hm1.update(h_xor);
        hm1.update(h_i);
        hm1.update(salt);
        hm1.update(pad_a);
        hm1.update(pad_b);
        hm1.update(server_k);
        let expected_m1 = hm1.finalize();
        assert_eq!(client_m1.as_slice(), expected_m1.as_slice());

        // Server M2 = SHA512(padA || M1 || K)
        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(expected_m1);
        hm2.update(server_k);
        let server_m2 = hm2.finalize();
        assert!(client.verify_server_proof(&server_m2));

        // Wrong PIN produces different M1 and fails proof verification
        let mut bad_client = SrpClient::with_private_key("0000", &[0x22u8; 32]).expect("bad srp");
        let bad_m1 = bad_client.step(&salt, &pad_b).expect("bad step");
        assert_ne!(bad_m1, client_m1);
        assert!(!bad_client.verify_server_proof(&server_m2));
    }

    #[test]
    fn test_hap_stream_multiblock_encryption_and_tamper_rejection() {
        let secret = [0xABu8; 32];
        let (c2s, s2c) = derive_hap_control_keys(&secret).expect("control keys");

        // Payload larger than 1024 bytes forces 3 HAP frames (1024 + 1024 + 500)
        let plaintext: Vec<u8> = (0..2548).map(|i| ((i * 37) & 0xFF) as u8).collect();

        let mut wire = Vec::new();
        {
            let mut writer = HapStream::new(&mut wire, &c2s, &s2c);
            writer.write_empty_frame().expect("write empty keepalive");
            writer.write_all(&plaintext).expect("write multi-block");
            assert_eq!(writer.write_seq(), 4); // 1 empty + 3 data chunks
        }

        // Server side reverses write/read keys
        let mut reader = HapStream::new(Cursor::new(wire.clone()), &s2c, &c2s);
        let mut decrypted = vec![0u8; plaintext.len()];
        reader
            .read_exact(&mut decrypted)
            .expect("decrypt multi-block skipping empty keepalive");
        assert_eq!(decrypted, plaintext);
        assert_eq!(reader.read_seq(), 4);

        // Tamper 1 bit in the Poly1305 tag and verify rejection
        let mut tampered = wire;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let mut bad_reader = HapStream::new(Cursor::new(tampered), &s2c, &c2s);
        let mut buf = vec![0u8; plaintext.len()];
        assert!(bad_reader.read_exact(&mut buf).is_err());
    }

    #[test]
    #[allow(deprecated)]
    fn test_pair_setup_m1_m6_and_pair_verify_v1_v4_loopback() {
        let pin = "3939";
        let salt = [0x33u8; 16];
        let atv_id = "02:AA:BB:CC:DD:01";
        let atv_ed_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let atv_ed_pub = atv_ed_key.verifying_key().to_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = listener.local_addr().expect("local addr");

        let server_atv_key = atv_ed_key.clone();
        let server_thread = thread::spawn(move || {
            // --- Connection 1: Pair-Setup M1..M6 ---
            let (mut conn, _) = listener.accept().expect("accept conn 1");
            let (v, b, pad_b) = test_srp_server_b(pin, &salt, &[0x44u8; 32]);

            // M1
            let (_uri1, m1_body) = read_http_request(&mut conn);
            let m1_tlv = decode_tlv8(&m1_body).expect("m1 tlv");
            assert_eq!(m1_tlv.get(&TLV_STATE).expect("m1 state"), &[1]);
            let m2_body = encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 2),
                TlvItem::new(TLV_SALT, salt.to_vec()),
                TlvItem::new(TLV_PUBLIC_KEY, pad_b.to_vec()),
            ]);
            write_http_tlv_ok(&mut conn, &m2_body);

            // M3
            let (_uri3, m3_body) = read_http_request(&mut conn);
            let m3_tlv = decode_tlv8(&m3_body).expect("m3 tlv");
            assert_eq!(m3_tlv.get(&TLV_STATE).expect("m3 state"), &[3]);
            let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("m3 pad_a");
            let client_m1 = m3_tlv.get(&TLV_PROOF).expect("m3 proof");

            let srv_k = test_srp_server_k(v, &b, pad_a, &pad_b);

            let mut hm2 = Sha512::new();
            hm2.update(pad_a);
            hm2.update(client_m1);
            hm2.update(srv_k);
            let m2_proof = hm2.finalize();
            let m4_body = encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 4),
                TlvItem::new(TLV_PROOF, m2_proof.to_vec()),
            ]);
            write_http_tlv_ok(&mut conn, &m4_body);

            // M5
            let (_uri5, m5_body) = read_http_request(&mut conn);
            let m5_tlv = decode_tlv8(&m5_body).expect("m5 tlv");
            assert_eq!(m5_tlv.get(&TLV_STATE).expect("m5 state"), &[5]);

            let enc_key = hkdf_sha512_32(
                &srv_k,
                b"Pair-Setup-Encrypt-Salt",
                b"Pair-Setup-Encrypt-Info",
            )
            .expect("enc key");
            let acc_sign_key = hkdf_sha512_32(
                &srv_k,
                b"Pair-Setup-Accessory-Sign-Salt",
                b"Pair-Setup-Accessory-Sign-Info",
            )
            .expect("acc sign key");

            let aead = ChaCha20Poly1305::new(Key::from_slice(&enc_key));
            let m5_plain = aead
                .decrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg05"),
                    Payload {
                        msg: m5_tlv.get(&TLV_ENCRYPTED_DATA).expect("m5 enc"),
                        aad: &[],
                    },
                )
                .expect("decrypt m5");
            let m5_sub = decode_tlv8(&m5_plain).expect("m5 sub");
            // Assert mandatory Tag 0x12 ScreenCapture OPACK ACL is present!
            assert_eq!(
                m5_sub.get(&TLV_ACL).expect("m5 acl"),
                &screen_capture_acl_opack()
            );
            let client_pub_bytes = m5_sub.get(&TLV_PUBLIC_KEY).expect("client pub").clone();
            let client_uuid = m5_sub.get(&TLV_IDENTIFIER).expect("client uuid").clone();

            let mut acc_sig_msg = Vec::new();
            acc_sig_msg.extend_from_slice(&acc_sign_key);
            acc_sig_msg.extend_from_slice(atv_id.as_bytes());
            acc_sig_msg.extend_from_slice(&atv_ed_pub);
            let acc_sig = server_atv_key.sign(&acc_sig_msg);

            let m6_sub = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
                TlvItem::new(TLV_PUBLIC_KEY, atv_ed_pub.to_vec()),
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
                .expect("encrypt m6");
            let m6_body = encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 6),
                TlvItem::new(TLV_ENCRYPTED_DATA, m6_enc),
            ]);
            write_http_tlv_ok(&mut conn, &m6_body);
            drop(conn);

            // --- Connection 2: Pair-Verify V1..V4 ---
            let (mut vconn, _) = listener.accept().expect("accept conn 2");
            let (_v1_uri, v1_body) = read_http_request(&mut vconn);
            let v1_tlv = decode_tlv8(&v1_body).expect("v1 tlv");
            let mut cli_xpub = [0u8; 32];
            cli_xpub.copy_from_slice(v1_tlv.get(&TLV_PUBLIC_KEY).expect("v1 pub"));

            let srv_xsec = StaticSecret::from([0x99u8; 32]);
            let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
            let shared = srv_xsec
                .diffie_hellman(&PublicKey::from(cli_xpub))
                .to_bytes();
            let vkey = hkdf_sha512_32(
                &shared,
                b"Pair-Verify-Encrypt-Salt",
                b"Pair-Verify-Encrypt-Info",
            )
            .expect("vkey");
            let vaead = ChaCha20Poly1305::new(Key::from_slice(&vkey));

            let mut v2_msg = Vec::new();
            v2_msg.extend_from_slice(&srv_xpub);
            v2_msg.extend_from_slice(atv_id.as_bytes());
            v2_msg.extend_from_slice(&cli_xpub);
            let v2_sig = server_atv_key.sign(&v2_msg);

            let v2_sub = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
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
                .expect("encrypt v2");
            let v2_body = encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 2),
                TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
                TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
            ]);
            write_http_tlv_ok(&mut vconn, &v2_body);

            // V3
            let (_v3_uri, v3_body) = read_http_request(&mut vconn);
            let v3_tlv = decode_tlv8(&v3_body).expect("v3 tlv");
            let v3_plain = vaead
                .decrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg03"),
                    Payload {
                        msg: v3_tlv.get(&TLV_ENCRYPTED_DATA).expect("v3 enc"),
                        aad: &[],
                    },
                )
                .expect("decrypt v3");
            let v3_sub = decode_tlv8(&v3_plain).expect("v3 sub");
            assert_eq!(v3_sub.get(&TLV_IDENTIFIER).expect("v3 id"), &client_uuid);

            let mut c_pub_arr = [0u8; 32];
            c_pub_arr.copy_from_slice(&client_pub_bytes);
            let c_vk = VerifyingKey::from_bytes(&c_pub_arr).expect("client vk");
            let mut c_sig_arr = [0u8; 64];
            c_sig_arr.copy_from_slice(v3_sub.get(&TLV_SIGNATURE).expect("v3 sig"));
            let mut c_msg = Vec::new();
            c_msg.extend_from_slice(&cli_xpub);
            c_msg.extend_from_slice(&client_uuid);
            c_msg.extend_from_slice(&srv_xpub);
            c_vk.verify_strict(&c_msg, &ed25519_dalek::Signature::from_bytes(&c_sig_arr))
                .expect("verify V3 client signature");

            let v4_body = encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]);
            write_http_tlv_ok(&mut vconn, &v4_body);
        });

        let setup = PairSetupClient::new("127.0.0.1", addr.port());
        let cred = setup
            .pair_setup_full(false, || Ok(pin.to_string()))
            .expect("Pair-Setup M1..M6 succeeded");
        assert_eq!(cred.device_id, atv_id);
        assert_eq!(cred.device_ltpk_hex, encode_hex(&atv_ed_pub));

        // Persist & reload credential vault
        let vault_path =
            std::env::temp_dir().join(format!("throwbeam-test-vault-{}.json", std::process::id()));
        let mut vault = CredentialVault::default();
        vault.put(cred.clone(), Some(&addr.to_string()));
        vault.save(&vault_path).expect("save vault");
        let reloaded = CredentialVault::load(&vault_path).expect("load vault");
        assert_eq!(reloaded.get(atv_id).expect("get cred"), &cred);
        let _ = std::fs::remove_file(&vault_path);

        // Pair-Verify V1..V4
        let mut vstream = TcpStream::connect(addr).expect("connect verify");
        let verifier = PairVerifyClient::new("127.0.0.1", addr.port(), &cred);
        let vres = verifier
            .verify_over_stream(&mut vstream)
            .expect("Pair-Verify V1..V4 succeeded");
        assert_ne!(vres.write_key, vres.read_key);
        server_thread.join().expect("server thread");
    }

    #[test]
    fn test_ptp_clock_anchor_and_time_announce_packet() {
        let clock = TimingClock::new(0x1122_3344_5566_7788, 0);
        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            "1234567".to_string(),
        );
        hdrs.insert("x-apple-processingtime".to_string(), "3".to_string());
        assert!(clock.anchor_from_headers(&hdrs));
        assert!(clock.is_anchored());

        let t1 = clock.now_ptp_nanos();
        let t2 = clock.now_ptp_nanos();
        assert!(t2 > t1);

        let pkt = pack_ptp_time_announce(39_690, t2, 44_100, clock.timeline_id(), true);
        assert_eq!(pkt.len(), 28);
        assert_eq!(pkt[0], 0x90);
        assert_eq!(pkt[1], PTP_PAYLOAD_TYPE);
        assert_eq!(&pkt[2..4], &[0x00, 0x07]);
        let parsed = unpack_ptp_time_announce(&pkt).expect("unpack 28B PTP");
        assert!(parsed.is_first);
        assert_eq!(
            parsed.sequence,
            crate::airplay2::ptp::PTP_SYNC_FIRST_SEQ_WORD
        );
        assert_eq!(parsed.playhead_rtp, 39_690);
        assert_eq!(parsed.next_rtp, 44_100);
        assert_eq!(
            parsed.next_rtp.wrapping_sub(parsed.playhead_rtp),
            LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
        );
        assert_eq!(parsed.ptp_nanos, t2);
        assert_eq!(parsed.timeline_id, 0x1122_3344_5566_7788);
    }

    #[test]
    fn test_video_header_avcc_cipher_and_synthetic_h264() {
        let frame = build_synthetic_h264_test_frame(
            320,
            192,
            3,
            SyntheticPatternStyle::AnimatedColorBarsIPcm,
        );
        assert_eq!(frame.sps[0] & 0x1F, 7);
        assert_eq!(frame.pps[0] & 0x1F, 8);
        assert_eq!(frame.idr_nalu[0] & 0x1F, 5);

        let avcc = frame.avcc_record();
        assert_eq!(avcc[0], 0x01);
        assert!(avcc.ends_with(&APPLE_TV_AVCC_TRAILER));

        let hdr_codec = ApScreenProtocolHeader {
            payload_size: avcc.len() as u32,
            payload_type: PAYLOAD_TYPE_CODEC_DATA,
            frame_flags: 0,
            payload_options: 0x0116,
            network_time: 0xAABB_CCDD_EEFF_0011,
            canvas_width: 1920.0,
            canvas_height: 1080.0,
            timeline_id: 0x1234,
            source_width: 320.0,
            source_height: 192.0,
        }
        .pack_apple_tv();
        assert_eq!(hdr_codec.len(), VIDEO_HEADER_SIZE);
        assert_eq!(&hdr_codec[4..8], &[0x01, 0x00, 0x16, 0x01]);
        assert_eq!(
            f32::from_bits(u32::from_le_bytes(
                hdr_codec[56..60].try_into().expect("width bytes")
            )),
            320.0
        );

        let hdr_hb = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: PAYLOAD_TYPE_HEARTBEAT,
            frame_flags: 0,
            payload_options: 0x001E,
            network_time: 100,
            canvas_width: 0.0,
            canvas_height: 0.0,
            timeline_id: 0xDEAD_BEEF_CAFE_BABE,
            source_width: 0.0,
            source_height: 0.0,
        }
        .pack_apple_tv();
        assert_eq!(&hdr_hb[4..8], &[0x02, 0x00, 0x1E, 0x00]);
        assert_eq!(
            u64::from_le_bytes(hdr_hb[40..48].try_into().expect("timeline bytes")),
            0xDEAD_BEEF_CAFE_BABE
        );

        // Encrypt & decrypt HAP DataStream ChaCha20-Poly1305 frame
        let secret = [0x42u8; 32];
        let conn_id = 987_654_321u64;
        let mut enc = VideoEncryptor::new(MirrorCipherMode::HapDataStreamChaCha, &secret, conn_id)
            .expect("enc");
        let dec = VideoEncryptor::new(MirrorCipherMode::HapDataStreamChaCha, &secret, conn_id)
            .expect("dec");
        let idr_au = frame.avcc_idr_au();

        let mut vh = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: PAYLOAD_TYPE_VIDEO,
            frame_flags: FRAME_FLAG_IDR,
            payload_options: 0,
            network_time: 0x5555,
            canvas_width: 1920.0,
            canvas_height: 1080.0,
            timeline_id: 0x9999,
            source_width: 320.0,
            source_height: 192.0,
        };
        let packet = enc.encrypt_frame(&mut vh, &idr_au).expect("encrypt frame");
        assert_eq!(packet.len(), VIDEO_HEADER_SIZE + idr_au.len() + 16);

        let (unpacked_hdr, plain) = dec.decrypt_chacha_frame(&packet, 0).expect("decrypt frame");
        assert_eq!(unpacked_hdr.payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(unpacked_hdr.frame_flags, FRAME_FLAG_IDR);
        assert_eq!(unpacked_hdr.timeline_id, 0x9999);
        assert_eq!(plain, idr_au);
    }

    #[test]
    #[allow(deprecated)]
    fn test_end_to_end_airplay2_sink_loopback_session() {
        let atv_id = "AA:BB:CC:DD:EE:01";
        let atv_ed = SigningKey::from_bytes(&[0x31u8; 32]);
        let client_ed = SigningKey::from_bytes(&[0x61u8; 32]);
        let cred = DeviceCredential {
            device_id: atv_id.to_string(),
            device_name: "Mock Apple TV 4K".to_string(),
            client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            client_ltsk_hex: encode_hex(&client_ed.to_bytes()),
            client_ltpk_hex: encode_hex(client_ed.verifying_key().as_bytes()),
            device_ltpk_hex: encode_hex(atv_ed.verifying_key().as_bytes()),
            paired_at_unix: 1_760_000_000,
        };

        let rtsp_listener = TcpListener::bind("127.0.0.1:0").expect("bind rtsp");
        let rtsp_port = rtsp_listener.local_addr().expect("rtsp addr").port();
        let video_listener = TcpListener::bind("127.0.0.1:0").expect("bind video");
        let video_port = video_listener.local_addr().expect("video addr").port();
        let ptp_udp = UdpSocket::bind("127.0.0.1:0").expect("bind ptp");
        let audio_ctrl_port = ptp_udp.local_addr().expect("ptp addr").port();
        ptp_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("ptp timeout");
        let audio_data_udp = UdpSocket::bind("127.0.0.1:0").expect("bind audio data");
        let audio_data_port = audio_data_udp.local_addr().expect("audio data addr").port();
        audio_data_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("audio data timeout");

        let expected_clock_id = 0x1234_5678_9ABC_DEF0u64;
        let received_frames = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let received_frames_bg = Arc::clone(&received_frames);
        let teardown_count = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let teardown_count_bg = Arc::clone(&teardown_count);
        let captured_audio_key = Arc::new(std::sync::Mutex::new([0u8; 32]));
        let captured_audio_key_bg = Arc::clone(&captured_audio_key);

        let video_thread = thread::spawn(move || {
            let (mut vconn, _) = video_listener.accept().expect("accept video");
            vconn
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("video timeout");
            for _ in 0..3 {
                let mut hdr_buf = [0u8; VIDEO_HEADER_SIZE];
                if vconn.read_exact(&mut hdr_buf).is_err() {
                    break;
                }
                let hdr = ApScreenProtocolHeader::unpack(&hdr_buf).expect("unpack video hdr");
                let mut payload = vec![0u8; hdr.payload_size as usize];
                if !payload.is_empty() {
                    vconn.read_exact(&mut payload).expect("read video payload");
                }
                if hdr.payload_type == PAYLOAD_TYPE_VIDEO {
                    received_frames_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });

        let server_thread = thread::spawn(move || {
            let (mut conn, _) = rtsp_listener.accept().expect("accept rtsp");
            conn.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("rtsp timeout");

            // 1. Pair-Verify V1..V4
            let (_u1, v1_body) = read_http_request(&mut conn);
            let v1 = decode_tlv8(&v1_body).expect("v1 tlv");
            let mut cli_xpub = [0u8; 32];
            cli_xpub.copy_from_slice(v1.get(&TLV_PUBLIC_KEY).expect("v1 pub"));

            let srv_xsec = StaticSecret::from([0x88u8; 32]);
            let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
            let shared = srv_xsec
                .diffie_hellman(&PublicKey::from(cli_xpub))
                .to_bytes();
            let vkey = hkdf_sha512_32(
                &shared,
                b"Pair-Verify-Encrypt-Salt",
                b"Pair-Verify-Encrypt-Info",
            )
            .expect("vkey");
            let vaead = ChaCha20Poly1305::new(Key::from_slice(&vkey));

            let mut msg = Vec::new();
            msg.extend_from_slice(&srv_xpub);
            msg.extend_from_slice(atv_id.as_bytes());
            msg.extend_from_slice(&cli_xpub);
            let sig = atv_ed.sign(&msg);
            let v2_sub = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
                TlvItem::new(TLV_SIGNATURE, sig.to_bytes().to_vec()),
            ]);
            let v2_enc = vaead
                .encrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                    Payload {
                        msg: &v2_sub,
                        aad: &[],
                    },
                )
                .expect("encrypt v2");
            write_http_tlv_ok(
                &mut conn,
                &encode_tlv8(&[
                    TlvItem::byte(TLV_STATE, 2),
                    TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
                    TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
                ]),
            );

            let (_u3, _v3_body) = read_http_request(&mut conn);
            write_http_tlv_ok(&mut conn, &encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]));

            // 2. Upgrade to HAP (server read=client write, server write=client read)
            let (c2s, s2c) = derive_hap_control_keys(&shared).expect("hap keys");
            let mut hap = HapStream::new(conn, &s2c, &c2s);

            let mut setup_phase = 0u32;
            while let Some((method, cseq, body)) = read_rtsp_request_over_stream(&mut hap) {
                match method.as_str() {
                    "OPTIONS" | "RECORD" | "SET_PARAMETER" | "POST" => {
                        write_rtsp_ok(&mut hap, &cseq, &[]);
                    }
                    "SETUP" => {
                        setup_phase += 1;
                        let req_plist = parse_bplist(&body).expect("setup bplist");
                        let resp_body = if setup_phase == 1 {
                            let req_dict = req_plist.as_dict().expect("setup1 dict");
                            let tpi = req_dict
                                .get("timingPeerInfo")
                                .expect("tpi")
                                .as_dict()
                                .expect("tpi dict");
                            assert_eq!(
                                tpi.get("SupportsClockPortMatchingOverride")
                                    .and_then(BplistValue::as_bool),
                                Some(true)
                            );
                            let mut tpi_resp = BTreeMap::new();
                            tpi_resp.insert(
                                "ClockID".to_string(),
                                BplistValue::UInt(expected_clock_id),
                            );
                            let mut d = BTreeMap::new();
                            d.insert("eventPort".to_string(), BplistValue::UInt(0));
                            d.insert("skipRecord".to_string(), BplistValue::Bool(false));
                            d.insert("timingPeerInfo".to_string(), BplistValue::Dict(tpi_resp));
                            encode_bplist(&BplistValue::Dict(d))
                        } else if setup_phase == 2 {
                            let req_dict = req_plist.as_dict().expect("setup2 dict");
                            if let Some(shk) = req_dict
                                .get("streams")
                                .and_then(BplistValue::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(BplistValue::as_dict)
                                .and_then(|s| s.get("shk"))
                                .and_then(BplistValue::as_bytes)
                            {
                                if shk.len() == 32 {
                                    if let Ok(mut guard) = captured_audio_key_bg.lock() {
                                        guard.copy_from_slice(shk);
                                    }
                                }
                            }
                            let mut s = BTreeMap::new();
                            s.insert(
                                "dataPort".to_string(),
                                BplistValue::UInt(audio_data_port as u64),
                            );
                            s.insert(
                                "controlPort".to_string(),
                                BplistValue::UInt(audio_ctrl_port as u64),
                            );
                            let mut d = BTreeMap::new();
                            d.insert(
                                "streams".to_string(),
                                BplistValue::Array(vec![BplistValue::Dict(s)]),
                            );
                            encode_bplist(&BplistValue::Dict(d))
                        } else {
                            let mut s = BTreeMap::new();
                            s.insert("dataPort".to_string(), BplistValue::UInt(video_port as u64));
                            let mut d = BTreeMap::new();
                            d.insert(
                                "streams".to_string(),
                                BplistValue::Array(vec![BplistValue::Dict(s)]),
                            );
                            encode_bplist(&BplistValue::Dict(d))
                        };
                        write_rtsp_ok(&mut hap, &cseq, &resp_body);
                    }
                    "TEARDOWN" => {
                        let c =
                            teardown_count_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                        write_rtsp_ok(&mut hap, &cseq, &[]);
                        if c >= 2 {
                            break;
                        }
                    }
                    _ => {
                        write_rtsp_ok(&mut hap, &cseq, &[]);
                    }
                }
            }
        });

        let device = DiscoveredDevice {
            id: atv_id.to_string(),
            name: "Mock Apple TV 4K".to_string(),
            host_name: "Mock-Apple-TV.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: rtsp_port,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: Some(cred.device_ltpk_hex.clone()),
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut cfg = AirPlay2SinkConfig::new(device, AirPlay2Auth::PairedCredential(cred));
        cfg.timing_protocol = TimingProtocolPreference::PtpWithNtpFallback;
        cfg.preferred_video_cipher = Some(MirrorCipherMode::HapDataStreamChaCha);

        let mut sink = AirPlay2Sink::new(cfg);
        sink.connect().expect("AirPlay2Sink connect");
        assert_eq!(sink.clock_id(), expected_clock_id);
        assert_eq!(sink.audio_data_port(), audio_data_port);

        // Send a 352-sample PCM S16LE audio frame via AudioFramer -> UDP audioDataPort;
        // this also anchors the initial 0x90 0xD7 PTP TimeAnnounce on audioControlPort.
        let mut tone = StereoTestToneGenerator::new();
        let af = tone.next_frame();
        sink.send_audio_frame(&af).expect("send audio frame");

        // Verify unprivileged PTP TimeAnnounce arrived on audioControlPort anchored to INITIAL_RTP_TIMESTAMP
        let mut ptp_buf = [0u8; 64];
        let (ptp_n, _) = ptp_udp.recv_from(&mut ptp_buf).expect("receive PTP 0xD7");
        let ptp_pkt = unpack_ptp_time_announce(&ptp_buf[..ptp_n]).expect("valid PTP 0xD7");
        assert!(ptp_pkt.is_first);
        assert_eq!(ptp_pkt.timeline_id, expected_clock_id);
        assert_eq!(ptp_pkt.playhead_rtp, 39_690);

        let mut audio_buf = [0u8; 2048];
        let (audio_n, _) = audio_data_udp
            .recv_from(&mut audio_buf)
            .expect("receive audio UDP packet");
        let audio_key = *captured_audio_key.lock().expect("lock audio key");
        let (hdr, plain_alac) =
            decrypt_audio_packet(&audio_buf[..audio_n], &audio_key).expect("decrypt audio RED");
        assert_eq!(hdr.payload_type, RTP_PAYLOAD_TYPE_AUDIO_RED);
        assert_eq!(hdr.seq, INITIAL_RTP_SEQ);
        assert!(!plain_alac.is_empty());

        // Send avcC + 2 synthetic H.264 IDR frames
        let f0 =
            build_synthetic_h264_test_frame(320, 192, 0, SyntheticPatternStyle::CompactGrayI16x16);
        sink.send_codec_data(&f0.avcc_record())
            .expect("send codec data");
        for seq in 0..2u64 {
            let vf = VideoFrame {
                sequence: seq,
                width: 320,
                height: 192,
                pts_ns: seq * 66_000_000,
                is_keyframe: true,
                format: PixelFormat::H264Avcc,
                handle: ZeroCopyBufferHandle::RingSlot {
                    slot_index: 0,
                    byte_len: f0.avcc_idr_au().len(),
                    stride: 320,
                },
                inline_payload: f0.avcc_idr_au(),
            };
            sink.send_video_frame(&vf).expect("send video frame");
        }

        // Verify heartbeat tick passes and sends RTSP POST /feedback
        sink.heartbeat_tick().expect("heartbeat tick");
        assert_eq!(sink.stats().video_frames_sent, 2);
        assert_eq!(sink.stats().audio_packets_sent, 1);
        assert_eq!(sink.stats().heartbeats_sent, 1);

        // Clean Dual TEARDOWN
        sink.teardown().expect("teardown");

        video_thread.join().expect("video thread");
        server_thread.join().expect("server thread");
        assert_eq!(received_frames.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(teardown_count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    fn read_http_request(conn: &mut TcpStream) -> (String, Vec<u8>) {
        let mut hdr = Vec::new();
        let mut one = [0u8; 1];
        loop {
            conn.read_exact(&mut one).expect("read http byte");
            hdr.push(one[0]);
            if hdr.len() >= 4 && &hdr[hdr.len() - 4..] == b"\r\n\r\n" {
                break;
            }
        }
        let s = String::from_utf8_lossy(&hdr[..hdr.len() - 4]);
        let mut lines = s.split("\r\n");
        let first = lines.next().unwrap_or("");
        let uri = first.split_whitespace().nth(1).unwrap_or("").to_string();
        let mut cl = 0usize;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    cl = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body = vec![0u8; cl];
        if cl > 0 {
            conn.read_exact(&mut body).expect("read http body");
        }
        (uri, body)
    }

    fn write_http_tlv_ok(conn: &mut TcpStream, body: &[u8]) {
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/pairing+tlv8\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        conn.write_all(hdr.as_bytes()).expect("write http hdr");
        conn.write_all(body).expect("write http body");
        conn.flush().expect("flush http");
    }

    fn read_rtsp_request_over_stream<S: Read>(stream: &mut S) -> Option<(String, String, Vec<u8>)> {
        let mut hdr = Vec::new();
        let mut one = [0u8; 1];
        loop {
            match stream.read(&mut one) {
                Ok(0) | Err(_) => return None,
                Ok(_) => {
                    hdr.push(one[0]);
                    if hdr.len() >= 4 && &hdr[hdr.len() - 4..] == b"\r\n\r\n" {
                        break;
                    }
                }
            }
        }
        let s = String::from_utf8_lossy(&hdr[..hdr.len() - 4]);
        let mut lines = s.split("\r\n");
        let first = lines.next()?;
        let method = first.split_whitespace().next()?.to_string();
        let mut cseq = "1".to_string();
        let mut cl = 0usize;
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                if k.trim().eq_ignore_ascii_case("cseq") {
                    cseq = v.trim().to_string();
                } else if k.trim().eq_ignore_ascii_case("content-length") {
                    cl = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body = vec![0u8; cl];
        if cl > 0 && stream.read_exact(&mut body).is_err() {
            return None;
        }
        Some((method, cseq, body))
    }

    fn write_rtsp_ok<S: Write>(stream: &mut S, cseq: &str, body: &[u8]) {
        let mut hdr = format!(
            "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nX-Apple-RequestReceivedTimestamp: 500000\r\nX-Apple-ProcessingTime: 2\r\n"
        );
        if !body.is_empty() {
            hdr.push_str(&format!(
                "Content-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ));
        } else {
            hdr.push_str("Content-Length: 0\r\n\r\n");
        }
        stream.write_all(hdr.as_bytes()).expect("write rtsp hdr");
        if !body.is_empty() {
            stream.write_all(body).expect("write rtsp body");
        }
        stream.flush().expect("flush rtsp");
    }

    // ========================================================================
    // Deterministic Socketless Sans-I/O Unit Tests
    // ========================================================================

    fn hap_decrypt_all(codec: &mut HapCodec, ct: &[u8]) -> Vec<u8> {
        codec.feed_ciphertext(ct);
        let mut out = Vec::new();
        while let Some(chunk) = codec.poll_plaintext().expect("hap poll plaintext") {
            out.extend_from_slice(&chunk);
        }
        out
    }

    fn decode_single_http(raw: &[u8]) -> HttpMessage {
        let mut dec = HttpByteDecoder::new();
        dec.feed(raw);
        let msg = dec
            .next_message()
            .expect("valid HTTP/RTSP framing")
            .expect("complete HTTP/RTSP message");
        assert!(dec.remaining().is_empty(), "unexpected trailing HTTP bytes");
        msg
    }

    fn build_http_tlv_ok_bytes(tlv: &[u8]) -> Vec<u8> {
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/pairing+tlv8\r\nContent-Length: {}\r\n\r\n",
            tlv.len()
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(tlv);
        out
    }

    fn build_rtsp_response_bytes(
        status: u16,
        reason: &str,
        cseq: u32,
        plist: Option<&BplistValue>,
    ) -> Vec<u8> {
        let body = plist.map(encode_bplist).unwrap_or_default();
        let mut hdr = format!(
            "RTSP/1.0 {status} {reason}\r\n\
             CSeq: {cseq}\r\n\
             X-Apple-RequestReceivedTimestamp: 1000000\r\n\
             X-Apple-ProcessingTime: 2\r\n"
        );
        if !body.is_empty() {
            hdr.push_str("Content-Type: application/x-apple-binary-plist\r\n");
        }
        hdr.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut out = hdr.into_bytes();
        out.extend_from_slice(&body);
        out
    }

    fn drain_all_outputs(proto: &mut dyn SansIoProtocol) -> Vec<ProtocolOutput> {
        let mut out = Vec::new();
        while let Some(o) = proto.poll_output() {
            out.push(o);
        }
        out
    }

    fn take_tcp_bytes(outputs: &[ProtocolOutput], channel: ChannelId) -> Vec<u8> {
        let mut buf = Vec::new();
        for o in outputs {
            if let ProtocolOutput::SendTcp { channel: ch, bytes } = o {
                if *ch == channel {
                    buf.extend_from_slice(bytes);
                }
            }
        }
        buf
    }

    #[test]
    fn test_socketless_rtsp_signaling_machine_full_lifecycle() {
        let mut rng = DeterministicRng::new(0x1122_3344_5566_7788);
        let secret = [0x5Au8; 32];
        let (c2s, s2c) = derive_hap_control_keys(&secret).expect("control keys");
        let (ev_write, ev_read) = derive_hap_event_keys(&secret).expect("event keys");

        let client_hap = HapCodec::new(&c2s, &s2c);
        let mut server_ctrl_hap = HapCodec::new(&s2c, &c2s);
        let mut server_event_hap = HapCodec::new(&ev_read, &ev_write);
        let clock = Arc::new(TimingClock::new(0, 0));

        let mut rtsp = RtspSignalingMachine::new(
            client_hap,
            secret.to_vec(),
            "AA:BB:CC:DD:EE:99".to_string(),
            "192.168.1.50:7000".to_string(),
            true,
            Some([192, 168, 1, 10]),
            Arc::clone(&clock),
            &mut rng,
        )
        .expect("rtsp init");

        let mut now_ns: TimestampNs = 10_000_000;
        rtsp.start().expect("rtsp start");

        // 1. OPTIONS
        let tx = take_tcp_bytes(&drain_all_outputs(&mut rtsp), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut server_ctrl_hap, &tx));
        assert_eq!(req.method.as_deref(), Some("OPTIONS"));
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq u32");
        let resp = server_ctrl_hap
            .encrypt_bytes(&build_rtsp_response_bytes(200, "OK", cseq, None))
            .expect("enc opt");
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &resp,
            },
            &mut rng,
        )
        .expect("handle opt");

        // 2. Phase 1 Control SETUP (returns eventPort=7002 and empty timingPeerList -> ClockID=0)
        let tx = take_tcp_bytes(&drain_all_outputs(&mut rtsp), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut server_ctrl_hap, &tx));
        assert_eq!(req.method.as_deref(), Some("SETUP"));
        let s1_plist = parse_bplist(&req.body).expect("s1 plist");
        assert_eq!(
            s1_plist
                .as_dict()
                .expect("s1 dict")
                .get("timingProtocol")
                .and_then(BplistValue::as_str),
            Some("PTP")
        );
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq u32");
        let mut s1_resp = BTreeMap::new();
        s1_resp.insert("eventPort".to_string(), BplistValue::UInt(7002));
        s1_resp.insert("skipRecord".to_string(), BplistValue::Bool(false));
        s1_resp.insert("timingPeerList".to_string(), BplistValue::Array(Vec::new()));
        let resp = server_ctrl_hap
            .encrypt_bytes(&build_rtsp_response_bytes(
                200,
                "OK",
                cseq,
                Some(&BplistValue::Dict(s1_resp)),
            ))
            .expect("enc s1");
        now_ns += 5_000_000;
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &resp,
            },
            &mut rng,
        )
        .expect("handle s1");

        let outs = drain_all_outputs(&mut rtsp);
        assert!(outs.contains(&ProtocolOutput::ConnectTcp {
            channel: ChannelId::EventTcp,
            port: 7002,
        }));
        assert!(outs.contains(&ProtocolOutput::BindUdp {
            channel: ChannelId::AudioControlUdp,
        }));
        assert_eq!(rtsp.ptp_negotiation_info(), (true, 0, true));

        // Connect EventTcp & bind AudioControlUdp
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpConnected {
                channel: ChannelId::EventTcp,
                local_ip: Some([192, 168, 1, 10]),
            },
            &mut rng,
        )
        .expect("event connected");
        rtsp.handle_input(
            now_ns,
            ProtocolInput::UdpBound {
                channel: ChannelId::AudioControlUdp,
                local_port: 54_321,
            },
            &mut rng,
        )
        .expect("udp bound");

        // 3. Phase 2 Audio SETUP: Feature 59 attempt -> 400 -> automatic legacy controlPort fallback
        let tx = take_tcp_bytes(&drain_all_outputs(&mut rtsp), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut server_ctrl_hap, &tx));
        let s2a_plist = parse_bplist(&req.body).expect("s2a plist");
        let s2a_stream = s2a_plist
            .as_dict()
            .expect("s2a dict")
            .get("streams")
            .and_then(BplistValue::as_array)
            .and_then(|a| a.first())
            .and_then(BplistValue::as_dict)
            .expect("s2a stream");
        assert!(s2a_stream.contains_key("streamConnections"));
        assert!(s2a_stream.contains_key("supportsDynamicStreamID"));
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq u32");
        let resp = server_ctrl_hap
            .encrypt_bytes(&build_rtsp_response_bytes(400, "Bad Request", cseq, None))
            .expect("enc 400");
        now_ns += 5_000_000;
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &resp,
            },
            &mut rng,
        )
        .expect("handle 400 fallback");

        // Legacy Phase 2 Audio SETUP retry
        let tx = take_tcp_bytes(&drain_all_outputs(&mut rtsp), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut server_ctrl_hap, &tx));
        let s2b_plist = parse_bplist(&req.body).expect("s2b plist");
        let s2b_stream = s2b_plist
            .as_dict()
            .expect("s2b dict")
            .get("streams")
            .and_then(BplistValue::as_array)
            .and_then(|a| a.first())
            .and_then(BplistValue::as_dict)
            .expect("s2b stream");
        assert!(!s2b_stream.contains_key("streamConnections"));
        assert!(!s2b_stream.contains_key("supportsDynamicStreamID"));
        assert_eq!(
            s2b_stream.get("controlPort").and_then(BplistValue::as_u64),
            Some(54_321)
        );
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq u32");
        let mut audio_s = BTreeMap::new();
        audio_s.insert("dataPort".to_string(), BplistValue::UInt(6000));
        audio_s.insert("controlPort".to_string(), BplistValue::UInt(6001));
        let mut s2_resp = BTreeMap::new();
        s2_resp.insert(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(audio_s)]),
        );
        let resp = server_ctrl_hap
            .encrypt_bytes(&build_rtsp_response_bytes(
                200,
                "OK",
                cseq,
                Some(&BplistValue::Dict(s2_resp)),
            ))
            .expect("enc s2b");
        now_ns += 5_000_000;
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &resp,
            },
            &mut rng,
        )
        .expect("handle s2b");

        // 4. Phase 3 Video SETUP -> RECORD -> SET_PARAMETER (x2) -> Streaming
        for expected_method in ["SETUP", "RECORD", "SET_PARAMETER", "SET_PARAMETER"] {
            let tx = take_tcp_bytes(&drain_all_outputs(&mut rtsp), ChannelId::ControlTcp);
            let req = decode_single_http(&hap_decrypt_all(&mut server_ctrl_hap, &tx));
            assert_eq!(req.method.as_deref(), Some(expected_method));
            let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq u32");
            let plist_resp = if expected_method == "SETUP" {
                let mut vs = BTreeMap::new();
                vs.insert("dataPort".to_string(), BplistValue::UInt(7100));
                let mut d = BTreeMap::new();
                d.insert(
                    "streams".to_string(),
                    BplistValue::Array(vec![BplistValue::Dict(vs)]),
                );
                Some(BplistValue::Dict(d))
            } else {
                None
            };
            let resp = server_ctrl_hap
                .encrypt_bytes(&build_rtsp_response_bytes(
                    200,
                    "OK",
                    cseq,
                    plist_resp.as_ref(),
                ))
                .expect("enc p3");
            now_ns += 5_000_000;
            rtsp.handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &resp,
                },
                &mut rng,
            )
            .expect("handle p3");
        }
        assert!(rtsp.is_streaming());
        assert!(rtsp.take_video_setup_ready());

        // 5. EventTcp reverse POST /event (updateTimingPeerInfo) updates ClockID & replies 200 OK
        let expected_cid = 0xCAFE_BABE_1234_5678u64;
        let mut tpi = BTreeMap::new();
        tpi.insert("ClockID".to_string(), BplistValue::UInt(expected_cid));
        let mut ev_root = BTreeMap::new();
        ev_root.insert(
            "type".to_string(),
            BplistValue::String("updateTimingPeerInfo".to_string()),
        );
        ev_root.insert("value".to_string(), BplistValue::Dict(tpi));
        let ev_body = encode_bplist(&BplistValue::Dict(ev_root));
        let mut ev_http = format!(
            "POST /event RTSP/1.0\r\nCSeq: 9\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            ev_body.len()
        )
        .into_bytes();
        ev_http.extend_from_slice(&ev_body);
        let ev_enc = server_event_hap.encrypt_bytes(&ev_http).expect("enc ev");
        rtsp.handle_input(
            now_ns,
            ProtocolInput::TcpBytes {
                channel: ChannelId::EventTcp,
                data: &ev_enc,
            },
            &mut rng,
        )
        .expect("handle ev");
        assert_eq!(clock.timeline_id(), expected_cid);
        assert_eq!(rtsp.take_updated_clock_id(), Some(expected_cid));
        let ev_reply = take_tcp_bytes(&drain_all_outputs(&mut rtsp), ChannelId::EventTcp);
        let ev_resp = decode_single_http(&hap_decrypt_all(&mut server_event_hap, &ev_reply));
        assert_eq!(ev_resp.status_code, Some(200));

        // 6. 2.0 s POST /feedback timeout
        let fb_deadline = rtsp.poll_timeout().expect("feedback deadline");
        assert_eq!(fb_deadline, now_ns + FEEDBACK_INTERVAL_NS);
        rtsp.handle_timeout(fb_deadline, &mut rng)
            .expect("feedback timeout");
        let tx = take_tcp_bytes(&drain_all_outputs(&mut rtsp), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut server_ctrl_hap, &tx));
        assert_eq!(req.method.as_deref(), Some("POST"));
        assert_eq!(req.uri.as_deref(), Some("/feedback"));
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq u32");
        let resp = server_ctrl_hap
            .encrypt_bytes(&build_rtsp_response_bytes(200, "OK", cseq, None))
            .expect("enc fb ok");
        rtsp.handle_input(
            fb_deadline + 1_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &resp,
            },
            &mut rng,
        )
        .expect("handle fb ok");
        assert_eq!(rtsp.feedback_count(), 1);

        // 7. Dual TEARDOWN (stream-level type=96/110 -> session-level {})
        rtsp.start_teardown().expect("start teardown");
        assert_eq!(rtsp.state(), &RtspSignalingState::TeardownStreamsSent);
        for td_step in 0..2 {
            let tx = take_tcp_bytes(&drain_all_outputs(&mut rtsp), ChannelId::ControlTcp);
            let req = decode_single_http(&hap_decrypt_all(&mut server_ctrl_hap, &tx));
            assert_eq!(req.method.as_deref(), Some("TEARDOWN"));
            let td_plist = parse_bplist(&req.body).expect("td plist");
            let td_dict = td_plist.as_dict().expect("td dict");
            if td_step == 0 {
                assert!(td_dict.contains_key("streams"));
            } else {
                assert!(td_dict.is_empty());
            }
            let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq u32");
            let resp = server_ctrl_hap
                .encrypt_bytes(&build_rtsp_response_bytes(200, "OK", cseq, None))
                .expect("enc td ok");
            rtsp.handle_input(
                fb_deadline + 2_000_000 + td_step * 1_000_000,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &resp,
                },
                &mut rng,
            )
            .expect("handle td ok");
        }
        assert!(rtsp.is_closed());
        let final_outs = drain_all_outputs(&mut rtsp);
        assert!(final_outs.contains(&ProtocolOutput::Event(SessionEvent::Torndown)));
        assert!(final_outs.contains(&ProtocolOutput::CloseChannel {
            channel: ChannelId::ControlTcp,
        }));
        assert!(final_outs.contains(&ProtocolOutput::CloseChannel {
            channel: ChannelId::EventTcp,
        }));
    }

    #[test]
    fn test_socketless_clock_sync_ptp_deadband_and_ntp_fallback() {
        // A. PTP (0xD7) smooth α-β PI phase-lock tracker (suppresses PipeWire burst jitter
        //    to <= 15 samples/tick while re-centering on > 22,050-sample external jumps)
        let clock_ptp = Arc::new(TimingClock::new(0x1122_3344_5566_7788, 0));
        let mut sync_ptp =
            ClockSyncMachine::new(Arc::clone(&clock_ptp), true, 0x1122_3344_5566_7788);
        assert_eq!(sync_ptp.mode(), TimingMode::PtpConfirmed);
        let t0: TimestampNs = 1_000_000_000;
        sync_ptp.start(t0, INITIAL_RTP_TIMESTAMP);
        let pkt0 = sync_ptp.poll_datagram().expect("initial PTP pkt");
        assert_eq!(pkt0.len(), PTP_SYNC_PACKET_LEN);
        let parsed0 = unpack_ptp_time_announce(&pkt0).expect("unpack ptp0");
        assert!(parsed0.is_first);
        assert_eq!(
            parsed0.playhead_rtp,
            INITIAL_RTP_TIMESTAMP - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
        );

        // At +1s, a transient +2,000-sample PipeWire batch burst is filtered to <= 15 samples
        let t1 = t0 + SYNC_INTERVAL_NS;
        let expected_rtp_1 = INITIAL_RTP_TIMESTAMP + ALAC_SAMPLE_RATE;
        sync_ptp.handle_timeout(t1, expected_rtp_1 + 2_000);
        let pkt1 = sync_ptp.poll_datagram().expect("locked PTP pkt");
        let parsed1 = unpack_ptp_time_announce(&pkt1).expect("unpack ptp1");
        assert!(!parsed1.is_first);
        let step1 = parsed1.playhead_rtp.wrapping_sub(parsed0.playhead_rtp) as i32;
        assert!(
            (step1 - ALAC_SAMPLE_RATE as i32).abs() <= 15,
            "transient +2000-sample jitter must be filtered to <= 15 samples/tick, got {step1}"
        );

        // At +2s, an unannounced > 22,050-sample (> 500 ms) external jump re-centers cleanly
        let t2 = t1 + SYNC_INTERVAL_NS;
        let jumped_rtp_2 = expected_rtp_1 + ALAC_SAMPLE_RATE + 25_000;
        sync_ptp.handle_timeout(t2, jumped_rtp_2);
        let pkt2 = sync_ptp.poll_datagram().expect("re-centered PTP pkt");
        let parsed2 = unpack_ptp_time_announce(&pkt2).expect("unpack ptp2");
        assert_eq!(
            parsed2.playhead_rtp,
            jumped_rtp_2 - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
        );

        // B. !supports_ptp immediately uses NTP (0xD4, 20 bytes)
        let clock_ntp = Arc::new(TimingClock::new(0, 0));
        let mut sync_ntp = ClockSyncMachine::new(clock_ntp, false, 0);
        assert_eq!(sync_ntp.mode(), TimingMode::Ntp);
        sync_ntp.start(t0, INITIAL_RTP_TIMESTAMP);
        let ntp_pkt = sync_ntp.poll_datagram().expect("initial NTP pkt");
        assert_eq!(ntp_pkt.len(), NTP_SYNC_PACKET_LEN);
        assert_eq!(ntp_pkt[1], NTP_PAYLOAD_TYPE);
        let parsed_ntp = unpack_ntp_time_announce(&ntp_pkt).expect("unpack ntp");
        assert!(parsed_ntp.is_first);

        // C1. tvOS 27.2+ empty clock list (ClockID == 0) on a negotiated "PTP" session stays in
        //     TimingMode::Ptp emitting 28-byte 0x80 0xD7 continuously past 1500ms (never 0xD4!).
        let clock_po = Arc::new(TimingClock::new(0, 0));
        let mut sync_po = ClockSyncMachine::new(clock_po, true, 0);
        assert_eq!(sync_po.mode(), TimingMode::Ptp);
        sync_po.start(t0, INITIAL_RTP_TIMESTAMP);
        let probe0 = sync_po.poll_datagram().expect("ptp port-override 0");
        assert_eq!(probe0.len(), PTP_SYNC_PACKET_LEN);
        assert_eq!(probe0[1], PTP_PAYLOAD_TYPE);

        assert!(!sync_po.handle_timeout(t0 + SYNC_INTERVAL_NS, INITIAL_RTP_TIMESTAMP + 44_100));
        assert_eq!(sync_po.mode(), TimingMode::Ptp);
        let ptp1 = sync_po.poll_datagram().expect("ptp port-override 1");
        assert_eq!(ptp1.len(), PTP_SYNC_PACKET_LEN);
        assert_eq!(ptp1[1], PTP_PAYLOAD_TYPE);

        // Past 1500ms (`PTP_PROBE_TIMEOUT_NS`) and at 2000ms, stays in TimingMode::Ptp on 0xD7
        assert!(!sync_po.handle_timeout(t0 + PTP_PROBE_TIMEOUT_NS, INITIAL_RTP_TIMESTAMP + 66_150));
        assert_eq!(sync_po.mode(), TimingMode::Ptp);
        assert!(sync_po.poll_datagram().is_none());
        assert!(!sync_po.handle_timeout(t0 + 2 * SYNC_INTERVAL_NS, INITIAL_RTP_TIMESTAMP + 88_200));
        assert_eq!(sync_po.mode(), TimingMode::Ptp);
        let ptp2 = sync_po.poll_datagram().expect("ptp port-override 2");
        assert_eq!(ptp2.len(), PTP_SYNC_PACKET_LEN);
        assert_eq!(ptp2[1], PTP_PAYLOAD_TYPE);

        // C2. Explicit `force_ntp_fallback` (Phase 1 "PTP" rejected -> "NTP" retry) emits 20B 0xD4
        let clock_fb = Arc::new(TimingClock::new(0, 0));
        let mut sync_fb = ClockSyncMachine::new(clock_fb, false, 0);
        sync_fb.force_ntp_fallback(t0, INITIAL_RTP_TIMESTAMP);
        sync_fb.start(t0, INITIAL_RTP_TIMESTAMP);
        assert_eq!(sync_fb.mode(), TimingMode::NtpFallback);
        let fb_pkt = sync_fb.poll_datagram().expect("ntp fallback pkt");
        assert_eq!(fb_pkt.len(), NTP_SYNC_PACKET_LEN);
        assert_eq!(fb_pkt[0], 0x90);
        assert_eq!(fb_pkt[1], NTP_PAYLOAD_TYPE);

        // D. Receiving ClockID (before or after 1500ms) locks PtpConfirmed
        let clock_late = Arc::new(TimingClock::new(0, 0));
        let mut sync_late = ClockSyncMachine::new(Arc::clone(&clock_late), true, 0);
        sync_late.start(t0, INITIAL_RTP_TIMESTAMP);
        let _ = sync_late.poll_datagram();
        assert!(
            !sync_late.handle_timeout(t0 + 2 * SYNC_INTERVAL_NS, INITIAL_RTP_TIMESTAMP + 88_200)
        );
        let _ = sync_late.poll_datagram();
        assert!(sync_late.on_clock_id_updated(0xABCD_EF01_2345_6789));
        assert_eq!(sync_late.mode(), TimingMode::PtpConfirmed);
        assert!(
            !sync_late.handle_timeout(t0 + 3 * SYNC_INTERVAL_NS, INITIAL_RTP_TIMESTAMP + 132_300)
        );
        assert_eq!(sync_late.mode(), TimingMode::PtpConfirmed);
    }

    #[test]
    fn test_socketless_video_channel_cipher_probe_fallback_and_framing() {
        let mut rng = DeterministicRng::new(0xDEAD_BEEF_0000_0001);
        let clock = Arc::new(TimingClock::new(0x1234_5678, 0));
        let secret = [0x33u8; 32];
        let mut video = VideoChannelMachine::new(clock, secret.to_vec(), None, 320, 192);
        assert_eq!(video.state(), VideoChannelState::Idle);

        // Attempt 1: HapDataStreamChaCha -> TcpConnected sends probe CodecData + IDR
        video.begin_attempt(7100, 1001).expect("begin attempt 1");
        assert_eq!(
            drain_all_outputs(&mut video),
            vec![ProtocolOutput::ConnectTcp {
                channel: ChannelId::VideoTcp,
                port: 7100,
            }]
        );
        let t0: TimestampNs = 50_000_000;
        video
            .handle_input(
                t0,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: None,
                },
                &mut rng,
            )
            .expect("tcp connected 1");
        let probe_outs = drain_all_outputs(&mut video);
        assert_eq!(probe_outs.len(), 2, "probe CodecData + probe IDR");
        assert_eq!(
            video.poll_timeout(),
            Some(t0 + VIDEO_CIPHER_PROBE_TIMEOUT_NS)
        );
        assert_eq!(
            video.active_cipher(),
            Some(MirrorCipherMode::HapDataStreamChaCha)
        );

        // Receiver rejects HapDataStreamChaCha before 120ms deadline -> advance to Aes128CtrStreamKey16
        video
            .handle_input(
                t0 + 40_000_000,
                ProtocolInput::TcpClosed {
                    channel: ChannelId::VideoTcp,
                },
                &mut rng,
            )
            .expect("tcp closed reprobe");
        assert!(video.take_reprobe_requested());
        assert_eq!(
            video.state(),
            VideoChannelState::NeedsRtspReprobe {
                next_mode: MirrorCipherMode::Aes128CtrStreamKey16,
            }
        );

        // Attempt 2: Aes128CtrStreamKey16 survives 120ms deadline -> Ready
        video.begin_attempt(7101, 1002).expect("begin attempt 2");
        assert_eq!(
            drain_all_outputs(&mut video),
            vec![ProtocolOutput::ConnectTcp {
                channel: ChannelId::VideoTcp,
                port: 7101,
            }]
        );
        let t1 = t0 + 60_000_000;
        video
            .handle_input(
                t1,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: None,
                },
                &mut rng,
            )
            .expect("tcp connected 2");
        let probe2_outs = drain_all_outputs(&mut video);
        assert_eq!(probe2_outs.len(), 2);

        // Before deadline: still Probing
        video
            .handle_timeout(t1 + VIDEO_CIPHER_PROBE_TIMEOUT_NS - 1, &mut rng)
            .expect("before deadline");
        assert!(!video.is_ready());

        // At exact 120ms deadline: locked Ready!
        video
            .handle_timeout(t1 + VIDEO_CIPHER_PROBE_TIMEOUT_NS, &mut rng)
            .expect("at deadline");
        assert!(video.is_ready());
        assert_eq!(
            video.take_ready_notified(),
            Some(MirrorCipherMode::Aes128CtrStreamKey16)
        );

        // Frame CodecData (0x01), Annex-B H.264 IDR (0x00), and Heartbeat (0x02)
        let synth =
            build_synthetic_h264_test_frame(320, 192, 1, SyntheticPatternStyle::CompactGrayI16x16);
        let mut annex_b = Vec::new();
        annex_b.extend_from_slice(&[0, 0, 0, 1]);
        annex_b.extend_from_slice(&synth.sps);
        annex_b.extend_from_slice(&[0, 0, 0, 1]);
        annex_b.extend_from_slice(&synth.pps);
        annex_b.extend_from_slice(&[0, 0, 0, 1]);
        annex_b.extend_from_slice(&synth.idr_nalu);

        let t2 = t1 + 200_000_000;
        video
            .handle_input(
                t2,
                ProtocolInput::EnqueueVideoFrame {
                    payload: &annex_b,
                    is_keyframe: true,
                    pts_ns: t2,
                    width: 320,
                    height: 192,
                },
                &mut rng,
            )
            .expect("enqueue annex-b frame");
        video.send_heartbeat(t2 + 16_000_000).expect("heartbeat");
        let media_outs = drain_all_outputs(&mut video);
        // Annex-B with new SPS/PPS emits CodecData (0x01) + Video IDR (0x00), plus Heartbeat (0x02)
        assert_eq!(media_outs.len(), 3);
        let mut payload_types = Vec::new();
        for o in &media_outs {
            if let ProtocolOutput::SendTcp {
                channel: ChannelId::VideoTcp,
                bytes,
            } = o
            {
                let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                    .expect("unpack header");
                payload_types.push(hdr.payload_type);
            }
        }
        assert_eq!(
            payload_types,
            vec![
                PAYLOAD_TYPE_CODEC_DATA,
                PAYLOAD_TYPE_VIDEO,
                PAYLOAD_TYPE_HEARTBEAT
            ]
        );
        assert_eq!(video.stats().frames_sent, 1);
        assert_eq!(video.stats().keyframes_sent, 1);
        assert_eq!(video.stats().heartbeats_sent, 1);
    }

    #[test]
    fn test_socketless_airplay2_session_end_to_end_lifecycle() {
        let mut rng = DeterministicRng::new(0xF00D_CAFE_1234_5678);
        let pin = "4829";
        let salt = [0x24u8; 16];
        let atv_id = "11:22:33:44:55:66";
        let atv_ed = SigningKey::from_bytes(&[0x51u8; 32]);
        let atv_pub = atv_ed.verifying_key().to_bytes();

        let device = DiscoveredDevice {
            id: atv_id.to_string(),
            name: "Socketless Apple TV 4K".to_string(),
            host_name: "Socketless-ATV.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            port: 7000,
            model: "AppleTV14,1".to_string(),
            features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: Some(encode_hex(&atv_pub)),
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut cfg = AirPlay2SessionConfig::new(device, AirPlay2Auth::InteractiveOnScreenPin);
        cfg.timing_protocol = TimingProtocolPreference::PtpWithNtpFallback;
        cfg.paired_at_unix = 1_760_200_000;
        let mut session = AirPlay2Session::new(cfg);

        // 1. Initial ConnectTcp(ControlTcp)
        assert_eq!(
            drain_all_outputs(&mut session),
            vec![ProtocolOutput::ConnectTcp {
                channel: ChannelId::ControlTcp,
                port: 7000,
            }]
        );

        let mut now_ns: TimestampNs = 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("control connected");

        // 2. POST /pair-pin-start -> 200 OK -> SessionEvent::PinRequired
        let tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let pin_req = decode_single_http(&tx);
        assert_eq!(pin_req.uri.as_deref(), Some("/pair-pin-start"));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &build_http_tlv_ok_bytes(&[]),
                },
                &mut rng,
            )
            .expect("pin-start ok");
        assert_eq!(
            drain_all_outputs(&mut session),
            vec![ProtocolOutput::Event(SessionEvent::PinRequired)]
        );

        // 3. Supply PIN -> SRP M1..M6 -> SessionEvent::Paired -> reconnect for Pair-Verify
        now_ns += 1_000_000;
        session
            .handle_input(now_ns, ProtocolInput::UserPin(pin.to_string()), &mut rng)
            .expect("supply pin");

        // Build mock SRP server
        let (v, b, pad_b) = test_srp_server_b(pin, &salt, &[0x47u8; 32]);

        // M1 -> M2
        let m1_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let m1_tlv = decode_tlv8(&decode_single_http(&m1_tx).body).expect("m1 tlv");
        assert_eq!(m1_tlv.get(&TLV_STATE).map(Vec::as_slice), Some(&[1u8][..]));
        let m2_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, pad_b.to_vec()),
        ]));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &m2_http,
                },
                &mut rng,
            )
            .expect("m2");

        // M3 -> M4
        let m3_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let m3_tlv = decode_tlv8(&decode_single_http(&m3_tx).body).expect("m3 tlv");
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("pad_a");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("client_m1");
        let srv_k = test_srp_server_k(v, &b, pad_a, &pad_b);
        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(client_m1);
        hm2.update(srv_k);
        let m4_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::new(TLV_PROOF, hm2.finalize().to_vec()),
        ]));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &m4_http,
                },
                &mut rng,
            )
            .expect("m4");

        // M5 -> M6
        let m5_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let m5_tlv = decode_tlv8(&decode_single_http(&m5_tx).body).expect("m5 tlv");
        let enc_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )
        .expect("m5 enc key");
        let acc_sign_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )
        .expect("acc sign key");
        let ps_aead = ChaCha20Poly1305::new(Key::from_slice(&enc_key));
        let _ = ps_aead
            .decrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg05"),
                Payload {
                    msg: m5_tlv.get(&TLV_ENCRYPTED_DATA).expect("m5 enc"),
                    aad: &[],
                },
            )
            .expect("decrypt m5");

        let mut acc_msg = Vec::new();
        acc_msg.extend_from_slice(&acc_sign_key);
        acc_msg.extend_from_slice(atv_id.as_bytes());
        acc_msg.extend_from_slice(&atv_pub);
        let acc_sig = atv_ed.sign(&acc_msg);
        let m6_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, atv_pub.to_vec()),
            TlvItem::new(TLV_SIGNATURE, acc_sig.to_bytes().to_vec()),
        ]);
        let m6_enc = ps_aead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg06"),
                Payload {
                    msg: &m6_sub,
                    aad: &[],
                },
            )
            .expect("encrypt m6");
        let m6_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 6),
            TlvItem::new(TLV_ENCRYPTED_DATA, m6_enc),
        ]));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &m6_http,
                },
                &mut rng,
            )
            .expect("m6");

        let m6_outs = drain_all_outputs(&mut session);
        let paired_cred = m6_outs.iter().find_map(|o| match o {
            ProtocolOutput::Event(SessionEvent::Paired(c)) => Some(c.clone()),
            _ => None,
        });
        let paired_cred = paired_cred.expect("SessionEvent::Paired emitted");
        assert_eq!(paired_cred.device_id, atv_id);
        assert!(m6_outs.contains(&ProtocolOutput::CloseChannel {
            channel: ChannelId::ControlTcp,
        }));
        assert!(m6_outs.contains(&ProtocolOutput::ConnectTcp {
            channel: ChannelId::ControlTcp,
            port: 7000,
        }));

        // 4. Reconnect ControlTcp -> Pair-Verify V1..V4
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("verify reconnect");
        let v1_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let v1_tlv = decode_tlv8(&decode_single_http(&v1_tx).body).expect("v1 tlv");
        let mut cli_xpub = [0u8; 32];
        cli_xpub.copy_from_slice(v1_tlv.get(&TLV_PUBLIC_KEY).expect("v1 pub"));
        let srv_xsec = StaticSecret::from([0x91u8; 32]);
        let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
        let shared = srv_xsec
            .diffie_hellman(&PublicKey::from(cli_xpub))
            .to_bytes();
        let vkey = hkdf_sha512_32(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("vkey");
        let vaead = ChaCha20Poly1305::new(Key::from_slice(&vkey));
        let mut v2_msg = Vec::new();
        v2_msg.extend_from_slice(&srv_xpub);
        v2_msg.extend_from_slice(atv_id.as_bytes());
        v2_msg.extend_from_slice(&cli_xpub);
        let v2_sig = atv_ed.sign(&v2_msg);
        let v2_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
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
            .expect("enc v2");
        let v2_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
            TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
        ]));
        now_ns += 1_000_000;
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
        let _v3_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let v4_http = build_http_tlv_ok_bytes(&encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]));
        now_ns += 1_000_000;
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

        // 5. Encrypted RTSP OPTIONS -> Phase 1 -> Phase 2 -> Phase 3 -> RECORD -> SET_PARAMETER
        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("ctrl hap keys");
        let (ev_w, ev_r) = derive_hap_event_keys(&shared).expect("ev hap keys");
        let mut srv_ctrl = HapCodec::new(&s2c, &c2s);
        let mut srv_ev = HapCodec::new(&ev_r, &ev_w);
        let mut captured_audio_key = [0u8; 32];

        // OPTIONS
        let tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &tx));
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq");
        let resp = srv_ctrl
            .encrypt_bytes(&build_rtsp_response_bytes(200, "OK", cseq, None))
            .expect("enc opt");
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &resp,
                },
                &mut rng,
            )
            .expect("handle opt");

        // Phase 1 Control SETUP (eventPort=7002, empty clock list -> Ptp probe)
        let tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &tx));
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq");
        let mut s1_d = BTreeMap::new();
        s1_d.insert("eventPort".to_string(), BplistValue::UInt(7002));
        s1_d.insert("skipRecord".to_string(), BplistValue::Bool(false));
        s1_d.insert("timingPeerList".to_string(), BplistValue::Array(Vec::new()));
        let resp = srv_ctrl
            .encrypt_bytes(&build_rtsp_response_bytes(
                200,
                "OK",
                cseq,
                Some(&BplistValue::Dict(s1_d)),
            ))
            .expect("enc s1");
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &resp,
                },
                &mut rng,
            )
            .expect("handle s1");
        let _ = drain_all_outputs(&mut session);

        // Connect EventTcp & bind AudioControlUdp
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::EventTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("ev connected");
        session
            .handle_input(
                now_ns,
                ProtocolInput::UdpBound {
                    channel: ChannelId::AudioControlUdp,
                    local_port: 55_000,
                },
                &mut rng,
            )
            .expect("udp bound");

        // Phase 2 Audio SETUP
        let tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &tx));
        let s2_p = parse_bplist(&req.body).expect("s2 plist");
        if let Some(shk) = s2_p
            .as_dict()
            .and_then(|d| d.get("streams"))
            .and_then(BplistValue::as_array)
            .and_then(|a| a.first())
            .and_then(BplistValue::as_dict)
            .and_then(|s| s.get("shk"))
            .and_then(BplistValue::as_bytes)
        {
            captured_audio_key.copy_from_slice(shk);
        }
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq");
        let mut s2_stream = BTreeMap::new();
        s2_stream.insert("dataPort".to_string(), BplistValue::UInt(6000));
        s2_stream.insert("controlPort".to_string(), BplistValue::UInt(6001));
        let mut s2_d = BTreeMap::new();
        s2_d.insert(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(s2_stream)]),
        );
        let resp = srv_ctrl
            .encrypt_bytes(&build_rtsp_response_bytes(
                200,
                "OK",
                cseq,
                Some(&BplistValue::Dict(s2_d)),
            ))
            .expect("enc s2");
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &resp,
                },
                &mut rng,
            )
            .expect("handle s2");

        let s2_outs = drain_all_outputs(&mut session);
        assert!(
            s2_outs.contains(&ProtocolOutput::Event(SessionEvent::TimingNegotiated {
                mode: TimingMode::Ptp,
                clock_id: 0,
            }))
        );
        assert!(s2_outs.iter().any(|o| matches!(
            o,
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioControlUdp,
                port: 6001,
                bytes,
            } if bytes.len() == PTP_SYNC_PACKET_LEN && bytes[1] == PTP_PAYLOAD_TYPE
        )));

        // EventTcp delivers ClockID -> TimingNegotiated { PtpConfirmed, clock_id }
        let confirmed_cid = 0x8877_6655_4433_2211u64;
        let mut tpi = BTreeMap::new();
        tpi.insert("ClockID".to_string(), BplistValue::UInt(confirmed_cid));
        let mut ev_root = BTreeMap::new();
        ev_root.insert(
            "type".to_string(),
            BplistValue::String("updateTimingPeerInfo".to_string()),
        );
        ev_root.insert("value".to_string(), BplistValue::Dict(tpi));
        let ev_body = encode_bplist(&BplistValue::Dict(ev_root));
        let mut ev_http = format!(
            "POST /event RTSP/1.0\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            ev_body.len()
        )
        .into_bytes();
        ev_http.extend_from_slice(&ev_body);
        let ev_enc = srv_ev.encrypt_bytes(&ev_http).expect("enc ev");
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::EventTcp,
                    data: &ev_enc,
                },
                &mut rng,
            )
            .expect("handle ev");
        let ev_outs = drain_all_outputs(&mut session);
        assert!(
            ev_outs.contains(&ProtocolOutput::Event(SessionEvent::TimingNegotiated {
                mode: TimingMode::PtpConfirmed,
                clock_id: confirmed_cid,
            }))
        );

        // Phase 3 Video SETUP -> RECORD -> SET_PARAMETER (x2)
        let mut last_ctrl_tx = take_tcp_bytes(&s2_outs, ChannelId::ControlTcp);
        for step in 0..4 {
            let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &last_ctrl_tx));
            let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq");
            let plist_resp = if step == 0 {
                let mut vs = BTreeMap::new();
                vs.insert("dataPort".to_string(), BplistValue::UInt(7100));
                let mut d = BTreeMap::new();
                d.insert(
                    "streams".to_string(),
                    BplistValue::Array(vec![BplistValue::Dict(vs)]),
                );
                Some(BplistValue::Dict(d))
            } else {
                None
            };
            let resp = srv_ctrl
                .encrypt_bytes(&build_rtsp_response_bytes(
                    200,
                    "OK",
                    cseq,
                    plist_resp.as_ref(),
                ))
                .expect("enc p3");
            now_ns += 1_000_000;
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &resp,
                    },
                    &mut rng,
                )
                .expect("handle p3");
            let outs = drain_all_outputs(&mut session);
            if step < 3 {
                last_ctrl_tx = take_tcp_bytes(&outs, ChannelId::ControlTcp);
            } else {
                assert!(outs.contains(&ProtocolOutput::ConnectTcp {
                    channel: ChannelId::VideoTcp,
                    port: 7100,
                }));
            }
        }

        // 6. Video cipher probe #1 (HapDataStreamChaCha) rejected -> RTSP Video reprobe -> #2 locks!
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: None,
                },
                &mut rng,
            )
            .expect("video conn 1");
        let _ = drain_all_outputs(&mut session);
        now_ns += 20_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpClosed {
                    channel: ChannelId::VideoTcp,
                },
                &mut rng,
            )
            .expect("video closed 1");
        let reprobe_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &reprobe_tx));
        assert_eq!(req.method.as_deref(), Some("SETUP"));
        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq");
        let mut vs2 = BTreeMap::new();
        vs2.insert("dataPort".to_string(), BplistValue::UInt(7101));
        let mut d2 = BTreeMap::new();
        d2.insert(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(vs2)]),
        );
        let resp = srv_ctrl
            .encrypt_bytes(&build_rtsp_response_bytes(
                200,
                "OK",
                cseq,
                Some(&BplistValue::Dict(d2)),
            ))
            .expect("enc reprobe");
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &resp,
                },
                &mut rng,
            )
            .expect("handle reprobe");
        assert!(
            drain_all_outputs(&mut session).contains(&ProtocolOutput::ConnectTcp {
                channel: ChannelId::VideoTcp,
                port: 7101,
            })
        );

        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: None,
                },
                &mut rng,
            )
            .expect("video conn 2");
        let _ = drain_all_outputs(&mut session);
        now_ns += VIDEO_CIPHER_PROBE_TIMEOUT_NS;
        session
            .handle_timeout(now_ns, &mut rng)
            .expect("probe 2 timeout locks Ready");
        let ready_outs = drain_all_outputs(&mut session);
        assert!(
            ready_outs.contains(&ProtocolOutput::Event(SessionEvent::StreamingReady {
                video_cipher: MirrorCipherMode::Aes128CtrStreamKey16,
                event_port: 7002,
                audio_data_port: 6000,
                audio_control_port: 6001,
                video_data_port: 7101,
            }))
        );
        assert!(session.is_streaming_ready());
        assert_eq!(
            session.negotiated_video_cipher(),
            Some(MirrorCipherMode::Aes128CtrStreamKey16)
        );

        // 7. Stream video + audio + handle 0xD5 audio NACK -> 0xD6 retransmit
        let synth =
            build_synthetic_h264_test_frame(320, 192, 2, SyntheticPatternStyle::CompactGrayI16x16);
        session
            .handle_input(
                now_ns,
                ProtocolInput::EnqueueVideoFrame {
                    payload: &synth.avcc_idr_au(),
                    is_keyframe: true,
                    pts_ns: now_ns,
                    width: 320,
                    height: 192,
                },
                &mut rng,
            )
            .expect("enqueue video");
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
            .expect("enqueue audio");
        let media_outs = drain_all_outputs(&mut session);
        assert!(media_outs.iter().any(|o| matches!(
            o,
            ProtocolOutput::SendTcp {
                channel: ChannelId::VideoTcp,
                ..
            }
        )));
        let audio_udp = media_outs.iter().find_map(|o| match o {
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioDataUdp,
                port: 6000,
                bytes,
            } => Some(bytes.clone()),
            _ => None,
        });
        let audio_udp = audio_udp.expect("audio UDP packet emitted");
        let (ahdr, _) =
            decrypt_audio_packet(&audio_udp, &captured_audio_key).expect("decrypt session audio");
        assert_eq!(ahdr.payload_type, RTP_PAYLOAD_TYPE_AUDIO_RED);
        assert_eq!(ahdr.seq, INITIAL_RTP_SEQ);

        // Inject 0xD5 NACK requesting INITIAL_RTP_SEQ (count = 1)
        let mut nack = [0u8; 8];
        nack[0] = 0x80;
        nack[1] = RTP_PAYLOAD_TYPE_NACK;
        nack[2..4].copy_from_slice(&INITIAL_RTP_SEQ.to_be_bytes());
        nack[4..6].copy_from_slice(&1u16.to_be_bytes());
        session
            .handle_input(
                now_ns,
                ProtocolInput::UdpDatagram {
                    channel: ChannelId::AudioControlUdp,
                    src_port: 6001,
                    data: &nack,
                },
                &mut rng,
            )
            .expect("handle nack");
        let nack_outs = drain_all_outputs(&mut session);
        assert!(nack_outs.iter().any(|o| matches!(
            o,
            ProtocolOutput::SendUdp {
                channel: ChannelId::AudioControlUdp,
                port: 6001,
                bytes,
            } if bytes.len() > 4 && bytes[1] == RTP_PAYLOAD_TYPE_RESEND
        )));
        assert_eq!(session.audio_stats().nacks_received, 1);
        assert_eq!(session.audio_stats().retransmits_sent, 1);

        // 8. Graceful RequestTeardown -> Dual TEARDOWN -> SessionEvent::Torndown
        session
            .handle_input(now_ns, ProtocolInput::RequestTeardown, &mut rng)
            .expect("request teardown");
        let mut td_outs = drain_all_outputs(&mut session);
        assert!(td_outs.contains(&ProtocolOutput::CloseChannel {
            channel: ChannelId::VideoTcp,
        }));
        for _ in 0..2 {
            let td_tx = take_tcp_bytes(&td_outs, ChannelId::ControlTcp);
            let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &td_tx));
            assert_eq!(req.method.as_deref(), Some("TEARDOWN"));
            let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("cseq");
            let resp = srv_ctrl
                .encrypt_bytes(&build_rtsp_response_bytes(200, "OK", cseq, None))
                .expect("enc td");
            now_ns += 1_000_000;
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &resp,
                    },
                    &mut rng,
                )
                .expect("handle td");
            td_outs = drain_all_outputs(&mut session);
        }
        assert!(td_outs.contains(&ProtocolOutput::Event(SessionEvent::Torndown)));
        assert!(session.is_closed());
    }

    fn build_rtsp_bplist_200(
        cseq: u32,
        extra_headers: &[(&str, &str)],
        body_plist: Option<&crate::bplist::BplistValue>,
    ) -> Vec<u8> {
        let body = body_plist.map(encode_bplist).unwrap_or_default();
        let mut hdr = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nServer: AirTunes/1005.13.2\r\n");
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

    #[test]
    fn test_four_hour_1_8m_packets_crystal_skew_marathon_all_loops() {
        use crate::airplay2::audio::RtpHeader;
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::ptp::PtpSyncPacket;
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };
        use crate::sans_io::DeterministicRng;

        // Full 4-hour (14,400 s = 1,804,273 packets) end-to-end AirPlay2Session simulation:
        // - Sender audio oscillator at +100 ppm (+4.41 samples/s) vs sender CLOCK_MONOTONIC
        // - Apple TV (ClockID 0x0211223344550008) at -100 ppm vs sender CLOCK_MONOTONIC
        // - 7,200 HAP-encrypted POST /feedback heartbeats with ms-quantized Apple TV headers,
        //   1-2 ms LAN jitter, and 80 ms asymmetric Wi-Fi retransmit spikes every 2 minutes!
        // - 14,400 1-second 0x80 0xD7 TimeAnnounce packets!
        let clock_id: u64 = 0x0211_2233_4455_0008;
        let atv_epoch_ns: u128 = 800_000_000_000_000;
        let true_atv_ns = |mono_ns: u64| -> u64 {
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
            client_ltsk_hex: crate::hex::encode_hex(&client_sk.to_bytes()),
            client_ltpk_hex: crate::hex::encode_hex(&client_sk.verifying_key().to_bytes()),
            device_ltpk_hex: crate::hex::encode_hex(&server_sk.verifying_key().to_bytes()),
            paired_at_unix: 1_700_000_000,
        };

        let mut cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
        cfg.timing_protocol = TimingProtocolPreference::PtpWithNtpFallback;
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

        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("control keys");
        let mut srv_ctrl = HapCodec::new(&s2c, &c2s);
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
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        let req_tx_ns = now_ns;
                        let recv_ms = (true_atv_ns(req_tx_ns + 1_000_000) / 1_000_000).to_string();
                        now_ns += 3_000_000;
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
                        let enc = srv_ctrl.encrypt_bytes(&reply).expect("enc reply");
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
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::VideoTcp,
                        bytes,
                    } => {
                        assert!(bytes.len() >= VIDEO_HEADER_SIZE);
                        let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                            .expect("unpack probe video hdr");
                        assert_eq!(hdr.network_time >> 63, 0);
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

        let compact_alac = [0x20, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x07];
        let audio_start_ns = now_ns;
        let total_duration_ns: u64 = 14_400u64 * 1_000_000_000u64; // 4 FULL HOURS (14,400 s!)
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
            let next_audio_ns = audio_start_ns
                + (((audio_pkt_idx as u128) * 352 * 1_000_000_000_000) / 44_104_410) as u64;
            if next_audio_ns > end_ns {
                break;
            }

            // Full ChaCha20-Poly1305 AEAD on first 2,000 packets and final 2,500 packets;
            // fast-sim framing on middle packets so all 1.8M+ packets run in ~1.5s in debug builds!
            if let Some(framer) = session.audio_framer.as_mut() {
                let skip_aead = (2_000..1_802_000).contains(&audio_pkt_idx);
                framer.set_fast_sim_skip_aead(skip_aead);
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
                            if audio_pkt_idx > 1 {
                                midstream_0x90_resets += 1;
                            }
                        } else {
                            periodic_0x80_count += 1;
                            if let Some(prev_ph) = prev_sync_playhead {
                                let step = sync_pkt.playhead_rtp.wrapping_sub(prev_ph) as i32;
                                assert!(
                                    (step - 44_100).abs() <= 15,
                                    "0x80 step exceeded +/-15 samples at pkt={audio_pkt_idx}: step={step}"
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
                                "RTP timestamp discontinuity at pkt={audio_pkt_idx}"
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
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        assert_eq!(req.method.as_deref(), Some("POST"));
                        assert_eq!(req.uri.as_deref(), Some("/feedback"));
                        let cseq: u32 = req.header("cseq").expect("fb cseq").parse().expect("u32");
                        feedback_replies += 1;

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
                        let enc_resp = srv_ctrl.encrypt_bytes(&resp_plain).expect("enc fb");
                        pending_fb_resp =
                            Some((now_ns + up_ns + proc_ms * 1_000_000 + down_ns, enc_resp));
                    }
                    _ => {}
                }
            }
        }

        assert!(
            audio_pkt_idx > 1_800_000,
            "4-hour marathon must process > 1,800,000 audio packets, got {audio_pkt_idx}"
        );
        assert_eq!(
            midstream_0x90_resets, 0,
            "zero mid-stream 0x90 resets allowed across 4 hours"
        );
        assert!(
            periodic_0x80_count >= 14_400,
            "expected >= 14,400 periodic 0x80 packets, got {periodic_0x80_count}"
        );
        assert!(feedback_replies >= 7_200);
        assert!(
            min_cushion_ns >= 95_000_000 && max_cushion_ns <= 105_000_000,
            "4-hour cushion bounds [{:.3} ms, {:.3} ms] must stay inside [95.0 ms, 105.0 ms]",
            min_cushion_ns as f64 / 1e6,
            max_cushion_ns as f64 / 1e6
        );
    }

    #[test]
    fn test_video_tcp_stall_audio_batch_and_trimmed_ring_never_emit_false_0x90() {
        use crate::airplay2::audio::RtpHeader;
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };
        use crate::sans_io::DeterministicRng;

        let dev = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:01".to_string(),
            name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            port: 7000,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
            status_flags: AirPlayStatusFlags::default(),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: None,
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut rng = DeterministicRng::new(0x1357_2468_ACE0_9BDF);
        let client_sk = SigningKey::from_bytes(&[0x15u8; 32]);
        let server_sk = SigningKey::from_bytes(&[0x25u8; 32]);
        let cred = DeviceCredential {
            device_id: dev.id.clone(),
            device_name: dev.name.clone(),
            client_uuid: "throwbeam-stall-test".to_string(),
            client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
            client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
            device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
            paired_at_unix: 1_700_000_000,
        };

        let mut cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
        cfg.timing_protocol = TimingProtocolPreference::PtpWithNtpFallback;
        cfg.preferred_video_cipher = Some(MirrorCipherMode::HapDataStreamChaCha);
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

        let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = session.poll_output() else {
            panic!("expected V1");
        };
        let mut http_srv = HttpByteDecoder::new();
        http_srv.feed(&v1_wire);
        let v1_msg = http_srv.next_message().expect("v1").expect("v1 msg");
        let v1_tlv = decode_tlv8(&v1_msg.body).expect("v1 tlv");
        let cli_eph: [u8; 32] = v1_tlv
            .get(&TLV_PUBLIC_KEY)
            .expect("pk")
            .as_slice()
            .try_into()
            .expect("32B");
        let srv_eph_sk = StaticSecret::from([0x44u8; 32]);
        let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
        let shared = srv_eph_sk
            .diffie_hellman(&PublicKey::from(cli_eph))
            .to_bytes();
        let vkey = hkdf_sha512_32(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("vkey");
        let mut sig_msg = Vec::new();
        sig_msg.extend_from_slice(&srv_eph_pub);
        sig_msg.extend_from_slice(b"02:AA:BB:CC:DD:01");
        sig_msg.extend_from_slice(&cli_eph);
        let sig = server_sk.sign(&sig_msg).to_bytes();
        let v2_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
            TlvItem::new(TLV_SIGNATURE, sig.to_vec()),
        ]);
        let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&vkey))
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                v2_sub.as_slice(),
            )
            .expect("enc v2");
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
        let _ = session.poll_output();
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

        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("ctrl keys");
        let mut srv_ctrl = HapCodec::new(&s2c, &c2s);
        while !session.is_streaming_ready() {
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
                            .expect("tcp");
                    }
                    ProtocolOutput::BindUdp { channel } => {
                        session
                            .handle_input(
                                now_ns,
                                ProtocolInput::UdpBound {
                                    channel,
                                    local_port: 61011,
                                },
                                &mut rng,
                            )
                            .expect("udp");
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &bytes));
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        now_ns += 2_000_000;
                        let body = match (req.method.as_deref(), cseq) {
                            (Some("SETUP"), 2) => Some(BplistValue::Dict(BTreeMap::from([(
                                "timingPeerInfo".to_string(),
                                BplistValue::Dict(BTreeMap::from([(
                                    "ClockID".to_string(),
                                    BplistValue::UInt(0x0211_2233_4455_0008),
                                )])),
                            )]))),
                            (Some("SETUP"), 3) => Some(BplistValue::Dict(BTreeMap::from([(
                                "streams".to_string(),
                                BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                                    ("type".to_string(), BplistValue::UInt(96)),
                                    ("dataPort".to_string(), BplistValue::UInt(57002)),
                                    ("controlPort".to_string(), BplistValue::UInt(53466)),
                                ]))]),
                            )]))),
                            (Some("SETUP"), 4) => Some(BplistValue::Dict(BTreeMap::from([(
                                "streams".to_string(),
                                BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                                    ("type".to_string(), BplistValue::UInt(110)),
                                    ("dataPort".to_string(), BplistValue::UInt(50015)),
                                ]))]),
                            )]))),
                            _ => None,
                        };
                        let resp = srv_ctrl
                            .encrypt_bytes(&build_rtsp_response_bytes(
                                200,
                                "OK",
                                cseq,
                                body.as_ref(),
                            ))
                            .expect("enc");
                        session
                            .handle_input(
                                now_ns,
                                ProtocolInput::TcpBytes {
                                    channel: ChannelId::ControlTcp,
                                    data: &resp,
                                },
                                &mut rng,
                            )
                            .expect("resp");
                    }
                    _ => {}
                }
            }
        }
        while session.poll_output().is_some() {}

        let compact_alac = [0x20, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x07];
        // Frame 0 anchors stream
        session
            .handle_input(
                now_ns,
                ProtocolInput::EnqueueAudioFrame {
                    payload: &compact_alac,
                    is_pcm_s16le: false,
                },
                &mut rng,
            )
            .expect("first audio");
        let mut rtp_cursor = None;
        while let Some(out) = session.poll_output() {
            if let ProtocolOutput::SendUdp {
                channel: ChannelId::AudioDataUdp,
                bytes,
                ..
            } = out
            {
                rtp_cursor = Some(RtpHeader::unpack(&bytes).expect("rtp").timestamp);
            }
        }
        let mut last_rtp = rtp_cursor.expect("first rtp");

        // Case 1: 183.6 ms stall (`23` contiguous frames queued in `audio_ring`, 0 dropped)
        // drained with per-frame capture-spaced timestamps -> ZERO 0x90 resets, exact +352 steps!
        now_ns += 23 * 7_981_859;
        for idx in 0..23u64 {
            let rem_after = 22 - idx;
            let frame_now_ns = now_ns - rem_after * 7_981_859;
            session
                .handle_input(
                    frame_now_ns,
                    ProtocolInput::EnqueueAudioFrame {
                        payload: &compact_alac,
                        is_pcm_s16le: false,
                    },
                    &mut rng,
                )
                .expect("batch frame");
        }
        let mut midstream_0x90 = 0usize;
        while let Some(out) = session.poll_output() {
            match out {
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioControlUdp,
                    bytes,
                    ..
                } => {
                    if unpack_ptp_time_announce(&bytes).expect("ptp").is_first {
                        midstream_0x90 += 1;
                    }
                }
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioDataUdp,
                    bytes,
                    ..
                } => {
                    let ts = RtpHeader::unpack(&bytes).expect("rtp").timestamp;
                    assert_eq!(ts.wrapping_sub(last_rtp), 352);
                    last_rtp = ts;
                }
                _ => {}
            }
        }
        assert_eq!(
            midstream_0x90, 0,
            "184 ms queued batch must never emit false 0x90 reset"
        );

        // Case 2: 279 ms stall (`35` frames produced -> `trim_oldest_keeping(8)` drops `27` via
        // `notify_audio_frames_dropped(27)`, then drains remaining `8` frames) -> ZERO 0x90 resets
        // and total RTP advance equals exact `35 * 352` samples!
        let rtp_before_trim = last_rtp;
        now_ns += 35 * 7_981_859;
        session.notify_audio_frames_dropped(27);
        for idx in 0..8u64 {
            let rem_after = 7 - idx;
            let frame_now_ns = now_ns - rem_after * 7_981_859;
            session
                .handle_input(
                    frame_now_ns,
                    ProtocolInput::EnqueueAudioFrame {
                        payload: &compact_alac,
                        is_pcm_s16le: false,
                    },
                    &mut rng,
                )
                .expect("post-trim batch frame");
        }
        while let Some(out) = session.poll_output() {
            match out {
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioControlUdp,
                    bytes,
                    ..
                } => {
                    if unpack_ptp_time_announce(&bytes).expect("ptp").is_first {
                        midstream_0x90 += 1;
                    }
                }
                ProtocolOutput::SendUdp {
                    channel: ChannelId::AudioDataUdp,
                    bytes,
                    ..
                } => {
                    last_rtp = RtpHeader::unpack(&bytes).expect("rtp").timestamp;
                }
                _ => {}
            }
        }
        assert_eq!(
            midstream_0x90, 0,
            "trimmed ring stall must never emit false 0x90 reset"
        );
        assert_eq!(
            last_rtp.wrapping_sub(rtp_before_trim),
            35 * 352,
            "RTP cursor must advance by exact 35 * 352 samples without duplicate resync inflation"
        );
    }

    #[test]
    fn test_rtsp_phase2_setup_48khz_alac_lpcm_and_automatic_44k1_fallback_on_400_and_461() {
        use crate::airplay2::audio::{
            decode_lpcm_s16be, decrypt_audio_packet, RtpHeader,
            AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
            AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO,
        };
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::ptp::LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K;
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };
        use crate::sans_io::DeterministicRng;

        #[derive(Clone, Copy)]
        enum MockPhase2Behavior {
            Accept48kAlac,
            Accept48kPcm,
            Reject48kFallbackTo44k1,
        }

        let run_case = |realtime_mask: u64, behavior: MockPhase2Behavior| {
            let dev = DiscoveredDevice {
                id: "02:AA:BB:CC:DD:01".to_string(),
                name: "Living Room".to_string(),
                host_name: "Living-Room.local".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
                port: 7000,
                model: "AppleTV11,1".to_string(),
                features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
                status_flags: AirPlayStatusFlags::default(),
                public_key_hex: None,
                pairing_id: None,
                source_version: Some("1005.13.2".to_string()),
                max_display_mode: Some((1920, 1080, 60)),
                keep_alive_send_stats_as_body: true,
                realtime_audio_formats: realtime_mask,
                discovery_source: DiscoverySource::DirectIpGetInfo,
            };

            let mut rng = DeterministicRng::new(0xA480_0000_1234_5678);
            let client_sk = SigningKey::from_bytes(&[0x31u8; 32]);
            let server_sk = SigningKey::from_bytes(&[0x41u8; 32]);
            let cred = DeviceCredential {
                device_id: dev.id.clone(),
                device_name: dev.name.clone(),
                client_uuid: "throwbeam-48k-test".to_string(),
                client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
                client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
                device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
                paired_at_unix: 1_700_000_000,
            };

            // Verify 0 dB unity mode is default in both AirPlay2SinkConfig and AirPlay2SessionConfig
            #[allow(deprecated)]
            {
                let sink_cfg = AirPlay2SinkConfig::new(
                    dev.clone(),
                    AirPlay2Auth::PairedCredential(cred.clone()),
                );
                assert!(
                    !sink_cfg.apply_tv_loudness_gain,
                    "AirPlay2SinkConfig must default to 0 dB bit-exact"
                );
            }

            let mut cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
            assert!(
                !cfg.apply_tv_loudness_gain,
                "AirPlay2SessionConfig must default to 0 dB bit-exact"
            );
            assert_eq!(
                cfg.timing_protocol,
                TimingProtocolPreference::NtpWithPtpFallback
            );
            cfg.timing_protocol = TimingProtocolPreference::PtpWithNtpFallback;
            cfg.preferred_video_cipher = Some(MirrorCipherMode::HapDataStreamChaCha);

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

            let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = session.poll_output() else {
                panic!("expected V1");
            };
            let mut http_srv = HttpByteDecoder::new();
            http_srv.feed(&v1_wire);
            let v1_msg = http_srv.next_message().expect("v1").expect("v1 msg");
            let v1_tlv = decode_tlv8(&v1_msg.body).expect("v1 tlv");
            let cli_eph: [u8; 32] = v1_tlv
                .get(&TLV_PUBLIC_KEY)
                .expect("pk")
                .as_slice()
                .try_into()
                .expect("32B");
            let srv_eph_sk = StaticSecret::from([0x55u8; 32]);
            let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
            let shared = srv_eph_sk
                .diffie_hellman(&PublicKey::from(cli_eph))
                .to_bytes();
            let vkey = hkdf_sha512_32(
                &shared,
                b"Pair-Verify-Encrypt-Salt",
                b"Pair-Verify-Encrypt-Info",
            )
            .expect("vkey");
            let mut sig_msg = Vec::new();
            sig_msg.extend_from_slice(&srv_eph_pub);
            sig_msg.extend_from_slice(b"02:AA:BB:CC:DD:01");
            sig_msg.extend_from_slice(&cli_eph);
            let sig = server_sk.sign(&sig_msg).to_bytes();
            let v2_sub = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
                TlvItem::new(TLV_SIGNATURE, sig.to_vec()),
            ]);
            let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&vkey))
                .encrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                    v2_sub.as_slice(),
                )
                .expect("enc v2");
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
            let _ = session.poll_output();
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

            let (c2s, s2c) = derive_hap_control_keys(&shared).expect("ctrl keys");
            let mut srv_ctrl = HapCodec::new(&s2c, &c2s);
            let mut phase1_uri: Option<String> = None;
            let mut audio_setup_attempts: Vec<(u64, u64, u64, u64, bool, u64)> = Vec::new();
            let mut record_rtp_info: Option<String> = None;
            let mut captured_audio_key = [0u8; 32];
            let mut initial_ptp: Option<crate::airplay2::ptp::PtpSyncPacket> = None;

            while !session.is_streaming_ready() {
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
                                .expect("tcp");
                        }
                        ProtocolOutput::BindUdp { channel } => {
                            session
                                .handle_input(
                                    now_ns,
                                    ProtocolInput::UdpBound {
                                        channel,
                                        local_port: 61011,
                                    },
                                    &mut rng,
                                )
                                .expect("udp");
                        }
                        ProtocolOutput::SendUdp {
                            channel: ChannelId::AudioControlUdp,
                            bytes,
                            ..
                        } => {
                            initial_ptp = Some(unpack_ptp_time_announce(&bytes).expect("ptp"));
                        }
                        ProtocolOutput::SendTcp {
                            channel: ChannelId::ControlTcp,
                            bytes,
                        } => {
                            let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &bytes));
                            let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                            now_ns += 2_000_000;

                            let mut status = 200u16;
                            let mut reason = "OK";
                            let mut body = None;

                            match req.method.as_deref() {
                                Some("SETUP") => {
                                    let parsed = parse_bplist(&req.body).expect("setup bplist");
                                    let stream_dict = parsed
                                        .as_dict()
                                        .and_then(|d| d.get("streams"))
                                        .and_then(BplistValue::as_array)
                                        .and_then(|a| a.first())
                                        .and_then(BplistValue::as_dict);
                                    let st_type = stream_dict
                                        .and_then(|s| s.get("type"))
                                        .and_then(BplistValue::as_u64);
                                    match st_type {
                                        None => {
                                            phase1_uri = req.uri.clone();
                                            body = Some(BplistValue::Dict(BTreeMap::from([(
                                                "timingPeerInfo".to_string(),
                                                BplistValue::Dict(BTreeMap::from([(
                                                    "ClockID".to_string(),
                                                    BplistValue::UInt(0x0211_2233_4455_0008),
                                                )])),
                                            )])));
                                        }
                                        Some(96) => {
                                            assert_eq!(
                                                req.uri, phase1_uri,
                                                "Phase 2 SETUP retries must keep Phase 1 RTSP session URI intact"
                                            );
                                            let sd = stream_dict.expect("type 96 dict");
                                            assert!(
                                                !sd.contains_key("asc"),
                                                "ALAC/LPCM SETUP must omit MPEG-4 AAC `asc`"
                                            );
                                            let conn_id = sd
                                                .get("streamConnectionID")
                                                .and_then(BplistValue::as_u64)
                                                .expect("streamConnectionID");
                                            let ct = sd
                                                .get("ct")
                                                .and_then(BplistValue::as_u64)
                                                .unwrap_or(0);
                                            let sr = sd
                                                .get("sr")
                                                .and_then(BplistValue::as_u64)
                                                .unwrap_or(0);
                                            let af = sd
                                                .get("audioFormat")
                                                .and_then(BplistValue::as_u64)
                                                .unwrap_or(0);
                                            let lat_max = sd
                                                .get("latencyMax")
                                                .and_then(BplistValue::as_u64)
                                                .unwrap_or(0);
                                            let is_f59 = sd.contains_key("streamConnections");
                                            if let Some(BplistValue::Data(k)) = sd.get("shk") {
                                                captured_audio_key.copy_from_slice(&k[..32]);
                                            }
                                            audio_setup_attempts
                                                .push((ct, sr, af, lat_max, is_f59, conn_id));

                                            let accept = match behavior {
                                                MockPhase2Behavior::Accept48kAlac => {
                                                    sr == 48_000
                                                        && af == AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO
                                                }
                                                MockPhase2Behavior::Accept48kPcm => {
                                                    sr == 48_000
                                                        && af == AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO
                                                }
                                                MockPhase2Behavior::Reject48kFallbackTo44k1 => {
                                                    sr == 44_100
                                                        && af == AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO
                                                        && is_f59
                                                }
                                            };
                                            if accept {
                                                body = Some(BplistValue::Dict(BTreeMap::from([(
                                                    "streams".to_string(),
                                                    BplistValue::Array(vec![BplistValue::Dict(
                                                        BTreeMap::from([
                                                            (
                                                                "type".to_string(),
                                                                BplistValue::UInt(96),
                                                            ),
                                                            (
                                                                "dataPort".to_string(),
                                                                BplistValue::UInt(57002),
                                                            ),
                                                            (
                                                                "controlPort".to_string(),
                                                                BplistValue::UInt(53466),
                                                            ),
                                                        ]),
                                                    )]),
                                                )])));
                                            } else if is_f59 {
                                                status = 461;
                                                reason = "Unsupported Transport";
                                            } else {
                                                status = 400;
                                                reason = "Bad Request";
                                            }
                                        }
                                        Some(110) => {
                                            body = Some(BplistValue::Dict(BTreeMap::from([(
                                                "streams".to_string(),
                                                BplistValue::Array(vec![BplistValue::Dict(
                                                    BTreeMap::from([
                                                        (
                                                            "type".to_string(),
                                                            BplistValue::UInt(110),
                                                        ),
                                                        (
                                                            "dataPort".to_string(),
                                                            BplistValue::UInt(50015),
                                                        ),
                                                    ]),
                                                )]),
                                            )])));
                                        }
                                        _ => {}
                                    }
                                }
                                Some("RECORD") => {
                                    assert_eq!(
                                        req.uri, phase1_uri,
                                        "RECORD must keep Phase 1 RTSP session URI intact"
                                    );
                                    record_rtp_info = req.header("rtp-info").map(str::to_string);
                                }
                                _ => {}
                            }

                            let resp = srv_ctrl
                                .encrypt_bytes(&build_rtsp_response_bytes(
                                    status,
                                    reason,
                                    cseq,
                                    body.as_ref(),
                                ))
                                .expect("enc");
                            session
                                .handle_input(
                                    now_ns,
                                    ProtocolInput::TcpBytes {
                                        channel: ChannelId::ControlTcp,
                                        data: &resp,
                                    },
                                    &mut rng,
                                )
                                .expect("resp");
                        }
                        _ => {}
                    }
                }
            }

            (
                session,
                rng,
                now_ns,
                audio_setup_attempts,
                record_rtp_info.expect("RECORD sent"),
                initial_ptp.expect("initial 0x90 PTP"),
                captured_audio_key,
            )
        };

        // Case 1: Native 48 kHz ALAC (0x100000, ct=2, latencyMax=40800, rtptime=48000, lead=4800)
        let (sess_a, _, _, attempts_a, rtp_info_a, ptp_a, _) = run_case(
            AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            MockPhase2Behavior::Accept48kAlac,
        );
        assert_eq!(attempts_a.len(), 1);
        assert_eq!(
            (
                attempts_a[0].0,
                attempts_a[0].1,
                attempts_a[0].2,
                attempts_a[0].3,
                attempts_a[0].4
            ),
            (
                2,
                48_000,
                AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
                40_800,
                true
            )
        );
        assert_eq!(rtp_info_a, "seq=1;rtptime=48000");
        assert_eq!(
            sess_a.negotiated_audio_codec(),
            RealtimeAudioFormat::Alac48kHz16BitStereo
        );
        assert_eq!(sess_a.audio_sample_rate(), 48_000);
        assert_eq!(sess_a.audio_frame_duration_ns(), 7_333_333);
        assert_eq!(
            ptp_a.playhead_rtp,
            48_000 - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K
        );

        // Case 2: Native 48 kHz LPCM (0x8000, ct=1, RFC 3551 L16 S16BE 1408B -> 1445B RED packet)
        let (mut sess_p, mut rng_p, now_p, attempts_p, rtp_info_p, ptp_p, key_p) = run_case(
            AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO,
            MockPhase2Behavior::Accept48kPcm,
        );
        assert_eq!(attempts_p.len(), 1);
        assert_eq!(
            (
                attempts_p[0].0,
                attempts_p[0].1,
                attempts_p[0].2,
                attempts_p[0].3,
                attempts_p[0].4
            ),
            (
                1,
                48_000,
                AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO,
                40_800,
                true
            )
        );
        assert_eq!(rtp_info_p, "seq=1;rtptime=48000");
        assert_eq!(
            sess_p.negotiated_audio_codec(),
            RealtimeAudioFormat::Pcm48kHz16BitStereo
        );
        assert_eq!(ptp_p.playhead_rtp, 43_200);
        while sess_p.poll_output().is_some() {}
        let mut sample_pcm = vec![0u8; RAW_PCM_FRAME_BYTES];
        sample_pcm[0..2].copy_from_slice(&(-12_345i16).to_le_bytes());
        sample_pcm[2..4].copy_from_slice(&(23_456i16).to_le_bytes());
        sess_p
            .handle_input(
                now_p,
                ProtocolInput::EnqueueAudioFrame {
                    payload: &sample_pcm,
                    is_pcm_s16le: true,
                },
                &mut rng_p,
            )
            .expect("enqueue 48k lpcm");
        let mut sent_udp = None;
        while let Some(out) = sess_p.poll_output() {
            if let ProtocolOutput::SendUdp {
                channel: ChannelId::AudioDataUdp,
                bytes,
                ..
            } = out
            {
                sent_udp = Some(bytes);
            }
        }
        let wire_lpcm = sent_udp.expect("48k lpcm udp packet");
        assert_eq!(wire_lpcm.len(), 1445);
        let (_, plain_be) = decrypt_audio_packet(&wire_lpcm, &key_p).expect("decrypt 48k lpcm");
        assert_eq!(&plain_be[0..2], &(-12_345i16).to_be_bytes());
        assert_eq!(&plain_be[2..4], &(23_456i16).to_be_bytes());
        assert_eq!(
            decode_lpcm_s16be(&plain_be).expect("decode s16be"),
            sample_pcm
        );

        // Case 3: Receiver rejects 48 kHz with 461 + 400 -> automatic fallback to 44.1 kHz Feature 59
        // with a fresh `streamConnectionID` on EVERY retry!
        let (sess_fb, _, _, attempts_fb, rtp_info_fb, ptp_fb, _) = run_case(
            AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            MockPhase2Behavior::Reject48kFallbackTo44k1,
        );
        let stripped_fb: Vec<(u64, u64, u64, u64, bool)> = attempts_fb
            .iter()
            .map(|&(ct, sr, af, lm, f59, _)| (ct, sr, af, lm, f59))
            .collect();
        assert_eq!(
            stripped_fb,
            vec![
                (
                    2,
                    48_000,
                    AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
                    40_800,
                    true
                ),
                (
                    2,
                    48_000,
                    AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
                    96_000,
                    false
                ),
                (
                    2,
                    44_100,
                    AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
                    37_485,
                    true
                ),
            ]
        );
        assert_ne!(
            attempts_fb[0].5, attempts_fb[1].5,
            "retry 1 must rotate streamConnectionID"
        );
        assert_ne!(
            attempts_fb[1].5, attempts_fb[2].5,
            "retry 2 must rotate streamConnectionID"
        );
        assert_ne!(
            attempts_fb[0].5, attempts_fb[2].5,
            "all streamConnectionIDs must be distinct"
        );
        assert_eq!(rtp_info_fb, "seq=1;rtptime=44100");
        assert_eq!(
            sess_fb.negotiated_audio_codec(),
            RealtimeAudioFormat::Alac44kHz16BitStereo
        );
        assert_eq!(sess_fb.audio_sample_rate(), 44_100);
        assert_eq!(sess_fb.audio_frame_duration_ns(), 7_981_859);
        assert_eq!(ptp_fb.playhead_rtp, 39_690);
        let _ = RtpHeader::unpack(&wire_lpcm).expect("valid rtp");
    }

    #[test]
    fn test_airplay2_session_four_hour_48khz_crystal_skew_marathon_1_96m_packets() {
        use crate::airplay2::audio::{
            decrypt_audio_packet, RtpHeader, AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
        };
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::ptp::PtpSyncPacket;
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };
        use crate::sans_io::DeterministicRng;

        // 4-HOUR (14,400 s = 1,963,834 packets @ 7.333 ms/packet) 48,000 Hz crystal-skew marathon:
        // - Sender PipeWire 48 kHz audio oscillator at +100 ppm (48,004.8 Hz) vs CLOCK_MONOTONIC
        // - Apple TV 4K (`0x0211223344550008`) at -100 ppm vs CLOCK_MONOTONIC (200 ppm combined skew)
        // - 7,200 HAP-encrypted POST /feedback heartbeats with 80 ms Wi-Fi spikes every 2 minutes
        // - 14,400 1-second 0x80 0xD7 TimeAnnounce packets maintaining exact 4,800-sample (100.0 ms) cushion!
        let clock_id: u64 = 0x0211_2233_4455_0008;
        let atv_epoch_ns: u128 = 800_000_000_000_000;
        let true_atv_ns = |mono_ns: u64| -> u64 {
            (atv_epoch_ns + ((mono_ns as u128) * 999_900_000) / 1_000_000_000) as u64
        };

        let dev = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:01".to_string(),
            name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            port: 7000,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
            status_flags: AirPlayStatusFlags::default(),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut rng = DeterministicRng::new(0x4800_0480_ACE0_9BDF);
        let client_sk = SigningKey::from_bytes(&[0x17u8; 32]);
        let server_sk = SigningKey::from_bytes(&[0x27u8; 32]);
        let cred = DeviceCredential {
            device_id: dev.id.clone(),
            device_name: dev.name.clone(),
            client_uuid: "throwbeam-48k-marathon-client".to_string(),
            client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
            client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
            device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
            paired_at_unix: 1_700_000_000,
        };

        let mut cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
        cfg.timing_protocol = TimingProtocolPreference::PtpWithNtpFallback;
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

        let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = session.poll_output() else {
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

        let srv_eph_sk = StaticSecret::from([0x39u8; 32]);
        let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
        let shared = srv_eph_sk
            .diffie_hellman(&PublicKey::from(client_eph_pub))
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
        let srv_sig = server_sk.sign(&srv_sig_msg).to_bytes();
        let v2_plain = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
            TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
        ]);
        let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&verify_key))
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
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
        let _ = session.poll_output();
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

        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("control keys");
        let mut srv_ctrl = HapCodec::new(&s2c, &c2s);
        let mut streaming_ready = false;
        let mut latest_sync: Option<PtpSyncPacket> = None;
        let mut captured_audio_key = [0u8; 32];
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
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        let req_tx_ns = now_ns;
                        let recv_ms = (true_atv_ns(req_tx_ns + 1_000_000) / 1_000_000).to_string();
                        now_ns += 3_000_000;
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
                                let parsed = parse_bplist(&req.body).expect("setup audio bplist");
                                let sd = parsed
                                    .as_dict()
                                    .and_then(|d| d.get("streams"))
                                    .and_then(BplistValue::as_array)
                                    .and_then(|a| a.first())
                                    .and_then(BplistValue::as_dict)
                                    .expect("stream 96");
                                assert_eq!(
                                    sd.get("sr").and_then(BplistValue::as_u64),
                                    Some(48_000)
                                );
                                assert_eq!(
                                    sd.get("audioFormat").and_then(BplistValue::as_u64),
                                    Some(AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO)
                                );
                                assert_eq!(
                                    sd.get("latencyMax").and_then(BplistValue::as_u64),
                                    Some(40_800)
                                );
                                if let Some(BplistValue::Data(k)) = sd.get("shk") {
                                    captured_audio_key.copy_from_slice(&k[..32]);
                                }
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
                        let enc = srv_ctrl.encrypt_bytes(&reply).expect("enc reply");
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
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::VideoTcp,
                        bytes,
                    } => {
                        assert!(bytes.len() >= VIDEO_HEADER_SIZE);
                        let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                            .expect("unpack probe video hdr");
                        assert_eq!(hdr.network_time >> 63, 0);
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
        assert_eq!(session.audio_sample_rate(), 48_000);
        assert_eq!(session.audio_frame_duration_ns(), 7_333_333);

        let compact_alac = [0x20, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x07];
        let audio_start_ns = now_ns;
        let total_duration_ns: u64 = 14_400u64 * 1_000_000_000u64; // 4 FULL HOURS (14,400 s!)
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
        let mut last_wire_packet: Vec<u8> = Vec::new();

        loop {
            // 48,000 Hz * (1 + 100 ppm) = 48,004.8 samples/s (`7.332600 ms` per 352-sample packet)
            let next_audio_ns = audio_start_ns
                + (((audio_pkt_idx as u128) * 352 * 1_000_000_000_000) / 48_004_800) as u64;
            if next_audio_ns > end_ns {
                break;
            }

            if let Some(framer) = session.audio_framer.as_mut() {
                let skip_aead = (2_000..1_961_500).contains(&audio_pkt_idx);
                framer.set_fast_sim_skip_aead(skip_aead);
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
                    .expect("48k marathon timeout");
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
                    .expect("enqueue 48k marathon audio");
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
                            if audio_pkt_idx > 1 {
                                midstream_0x90_resets += 1;
                            }
                        } else {
                            periodic_0x80_count += 1;
                            if let Some(prev_ph) = prev_sync_playhead {
                                let step = sync_pkt.playhead_rtp.wrapping_sub(prev_ph) as i32;
                                assert!(
                                    (step - 48_000).abs() <= 16,
                                    "48 kHz 0x80 step exceeded +/-16 samples at pkt={audio_pkt_idx}: step={step}"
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
                                "48 kHz RTP timestamp discontinuity at pkt={audio_pkt_idx}"
                            );
                        }
                        if let Some(prev_sq) = prev_rtp_seq {
                            assert_eq!(
                                hdr.seq,
                                prev_sq.wrapping_add(1),
                                "48 kHz RTP sequence discontinuity at pkt={audio_pkt_idx}"
                            );
                        }
                        prev_rtp_ts = Some(hdr.timestamp);
                        prev_rtp_seq = Some(hdr.seq);
                        if audio_pkt_idx >= 1_963_830 {
                            last_wire_packet = bytes;
                        }

                        let sync_pkt = latest_sync.expect("active sync packet");
                        let rtp_lead =
                            (hdr.timestamp.wrapping_sub(sync_pkt.playhead_rtp) as i32) as i128;
                        let target_dac_atv_ns =
                            (sync_pkt.ptp_nanos as i128) + (rtp_lead * 1_000_000_000) / 48_000;
                        let actual_atv_ns = true_atv_ns(now_ns) as i128;
                        let cushion_ns = target_dac_atv_ns - actual_atv_ns;
                        min_cushion_ns = min_cushion_ns.min(cushion_ns);
                        max_cushion_ns = max_cushion_ns.max(cushion_ns);
                        assert!(
                            (95_000_000..=105_000_000).contains(&cushion_ns),
                            "48 kHz receiver playout cushion drifted outside 100ms +/- 5ms at pkt={audio_pkt_idx}: {:.3} ms",
                            cushion_ns as f64 / 1e6
                        );
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("fb cseq").parse().expect("u32");
                        feedback_replies += 1;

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
                        let enc_resp = srv_ctrl.encrypt_bytes(&resp_plain).expect("enc fb");
                        pending_fb_resp =
                            Some((now_ns + up_ns + proc_ms * 1_000_000 + down_ns, enc_resp));
                    }
                    _ => {}
                }
            }
        }

        // Verify real ChaCha20-Poly1305 AEAD decryption succeeds on the ~1.96M-th packet!
        let (_, dec_tail) =
            decrypt_audio_packet(&last_wire_packet, &captured_audio_key).expect("decrypt tail pkt");
        assert!(dec_tail.ends_with(&compact_alac));

        assert!(
            audio_pkt_idx > 1_960_000,
            "4-hour 48 kHz marathon must process > 1,960,000 audio packets, got {audio_pkt_idx}"
        );
        assert_eq!(
            midstream_0x90_resets, 0,
            "zero mid-stream 0x90 resets allowed across 4 hours at 48 kHz"
        );
        assert!(periodic_0x80_count >= 14_400);
        assert!(feedback_replies >= 7_200);
        assert!(
            min_cushion_ns >= 95_000_000 && max_cushion_ns <= 105_000_000,
            "4-hour 48 kHz cushion bounds [{:.3} ms, {:.3} ms] must stay inside [95.0 ms, 105.0 ms]",
            min_cushion_ns as f64 / 1e6,
            max_cushion_ns as f64 / 1e6
        );
    }

    #[test]
    fn test_tvos27_2_1_clock_id_zero_port_override_4_5_hour_burst_audio_playout_cushion_locked() {
        use crate::airplay2::audio::{
            decrypt_audio_packet, RtpHeader, AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
        };
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::ptp::PtpSyncPacket;
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };
        use crate::sans_io::DeterministicRng;

        // 4.5-HOUR (`16,200 s` > `4 hours`, spanning `16m 20s` -> `21m 32s` -> `26m 49s` -> `4h 30m`)
        // regression test reproducing the exact `AppleTV11,1` (`tvOS 27.2.1`) failure profile:
        // - Phase 1 Control `SETUP` negotiates `"timingProtocol": "PTP"` +
        //   `"SupportsClockPortMatchingOverride": true` and returns `200 OK` with empty
        //   `timingPeerList` (`ClockID == 0`).
        // - `EventTcp` connects and delivers `0` bytes across the entire 4.5-hour session.
        // - Receiver hardware clock runs `+32 ppm` fast vs sender `CLOCK_MONOTONIC`, while sender
        //   PipeWire audio oscillator runs `-20 ppm` slow vs `CLOCK_MONOTONIC` (`-52 ppm` combined
        //   skew — the exact skew that previously exhausted the `100 ms` cushion at `26m 49s` when
        //   `ClockSyncMachine` halted `0xD7` at `t = 1.5 s`!).
        // - Audio arrives in `21.33 ms` (`1024`-sample PipeWire quantum) multi-packet bursts (`2..3`
        //   `352`-sample packets per wakeup).
        let atv_epoch_ns: u128 = 910_000_000_000_000;
        let true_atv_ns = |mono_ns: u64| -> u64 {
            (atv_epoch_ns + ((mono_ns as u128) * 1_000_032_000) / 1_000_000_000) as u64
        };

        let dev = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:01".to_string(),
            name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            port: 7000,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
            status_flags: AirPlayStatusFlags::default(),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut rng = DeterministicRng::new(0x08EC_A791_2721_00D7);
        let client_sk = SigningKey::from_bytes(&[0x19u8; 32]);
        let server_sk = SigningKey::from_bytes(&[0x29u8; 32]);
        let cred = DeviceCredential {
            device_id: dev.id.clone(),
            device_name: dev.name.clone(),
            client_uuid: "throwbeam-tvos2721-cid0-client".to_string(),
            client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
            client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
            device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
            paired_at_unix: 1_700_000_000,
        };

        let mut cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
        cfg.timing_protocol = TimingProtocolPreference::PtpWithNtpFallback;
        let mut session = AirPlay2Session::new(cfg);
        let _ = session.poll_output();

        let mut now_ns: TimestampNs = 1_000_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 50]),
                },
                &mut rng,
            )
            .expect("connect control");

        let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = session.poll_output() else {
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

        let srv_eph_sk = StaticSecret::from([0x49u8; 32]);
        let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
        let shared = srv_eph_sk
            .diffie_hellman(&PublicKey::from(client_eph_pub))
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
        let srv_sig = server_sk.sign(&srv_sig_msg).to_bytes();
        let v2_plain = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
            TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
        ]);
        let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&verify_key))
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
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
        let _ = session.poll_output();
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

        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("control keys");
        let mut srv_ctrl = HapCodec::new(&s2c, &c2s);
        let mut streaming_ready = false;
        let mut latest_sync: Option<PtpSyncPacket> = None;
        let mut captured_audio_key = [0u8; 32];
        let mut checked_options_anchor = false;

        for _ in 0..64 {
            while let Some(out) = session.poll_output() {
                match out {
                    ProtocolOutput::ConnectTcp { channel, .. } => {
                        session
                            .handle_input(
                                now_ns,
                                ProtocolInput::TcpConnected {
                                    channel,
                                    local_ip: Some([192, 0, 2, 50]),
                                },
                                &mut rng,
                            )
                            .expect("tcp connected");
                    }
                    ProtocolOutput::BindUdp { channel } => {
                        let port = if channel == ChannelId::AudioDataUdp {
                            61020
                        } else {
                            61021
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
                        assert_eq!(bytes.len(), PTP_SYNC_PACKET_LEN);
                        assert_eq!(bytes[1], PTP_PAYLOAD_TYPE);
                        latest_sync = Some(unpack_ptp_time_announce(&bytes).expect("ptp startup"));
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        let req_tx_ns = now_ns;
                        let recv_ms = (true_atv_ns(req_tx_ns + 1_000_000) / 1_000_000).to_string();
                        now_ns += 3_000_000; // 1 ms up + 1 ms proc + 1 ms down (`net_rtt = 2.0 ms`)
                        let ts_hdrs = [
                            ("X-Apple-RequestReceivedTimestamp", recv_ms.as_str()),
                            ("X-Apple-ProcessingTime", "1"),
                        ];
                        let reply = match req.method.as_deref() {
                            Some("SETUP") if cseq == 2 => {
                                let p1 = parse_bplist(&req.body).expect("phase 1 bplist");
                                let p1_dict = p1.as_dict().expect("phase 1 dict");
                                assert_eq!(
                                    p1_dict.get("timingProtocol").and_then(BplistValue::as_str),
                                    Some("PTP")
                                );
                                // Exact tvOS 27.2.1 response: eventPort + empty timingPeerList, ClockID == 0!
                                let mut s1 = BTreeMap::new();
                                s1.insert("eventPort".to_string(), BplistValue::UInt(50001));
                                s1.insert(
                                    "timingPeerList".to_string(),
                                    BplistValue::Array(Vec::new()),
                                );
                                build_rtsp_bplist_200(cseq, &ts_hdrs, Some(&BplistValue::Dict(s1)))
                            }
                            Some("SETUP") if cseq == 3 => {
                                let parsed = parse_bplist(&req.body).expect("setup audio bplist");
                                if let Some(BplistValue::Data(k)) = parsed
                                    .as_dict()
                                    .and_then(|d| d.get("streams"))
                                    .and_then(BplistValue::as_array)
                                    .and_then(|a| a.first())
                                    .and_then(BplistValue::as_dict)
                                    .and_then(|s| s.get("shk"))
                                {
                                    captured_audio_key.copy_from_slice(&k[..32]);
                                }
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
                        let enc = srv_ctrl.encrypt_bytes(&reply).expect("enc reply");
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
                        if cseq == 1 {
                            // Verify `OPTIONS *` (`CSeq: 1`) recorded its true `req_tx_ns` and
                            // established `min_rtt_ns = 2.0 ms`!
                            assert_eq!(session.clock().min_rtt_ns(), Some(2_000_000));
                            checked_options_anchor = true;
                        }
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::VideoTcp,
                        bytes,
                    } => {
                        assert!(bytes.len() >= VIDEO_HEADER_SIZE);
                        let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                            .expect("unpack probe video hdr");
                        assert_eq!(hdr.network_time >> 63, 0);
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
        assert!(checked_options_anchor);
        assert_eq!(session.timing_mode(), Some(TimingMode::Ptp));
        assert_eq!(session.clock_id(), 0);

        let compact_alac = [0x20, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x07];
        let frame_dur_ns = session.audio_frame_duration_ns();
        let audio_start_ns = now_ns;
        let total_duration_ns: u64 = 16_200u64 * 1_000_000_000u64; // 4.5 FULL HOURS (16,200 s!)
        let end_ns = audio_start_ns + total_duration_ns + 50_000_000;

        let mut quantum_idx: u64 = 0;
        let mut accum_samples: u64 = 0;
        let mut audio_pkt_idx: u64 = 0;
        let mut prev_rtp_ts: Option<u32> = None;
        let mut prev_rtp_seq: Option<u16> = None;
        let mut prev_sync_playhead: Option<u32> = None;
        let mut prev_sync_ptp: Option<u64> = None;
        let mut midstream_0x90_resets: u64 = 0;
        let mut periodic_0x80_d7_count: u64 = 0;
        let mut feedback_replies: u64 = 0;
        let mut pending_fb_resp: Option<(TimestampNs, Vec<u8>)> = None;
        let mut min_capture_cushion_ns: i128 = i128::MAX;
        let mut max_capture_cushion_ns: i128 = i128::MIN;
        let mut initial_stream_lead_ns: Option<i128> = None;
        let mut locked_stream_lead_ns: Option<i128> = None;
        let mut max_stream_lead_drift_ns: i128 = 0;
        let mut max_locked_lead_drift_ns: i128 = 0;
        let mut min_arrival_margin_ns: i128 = i128::MAX;
        let mut max_arrival_margin_ns: i128 = i128::MIN;
        let mut last_wire_packet: Vec<u8> = Vec::new();

        loop {
            // 1024-sample PipeWire quantum every ~21.3338 ms at 48,000 Hz * (1 - 20 ppm) = 47,999.04 Hz
            let next_quantum_ns = audio_start_ns
                + (((quantum_idx + 1) as u128 * 1024 * 1_000_000_000_000) / 47_999_040) as u64;
            if next_quantum_ns > end_ns {
                break;
            }

            if let Some(framer) = session.audio_framer.as_mut() {
                let skip_aead = (2_000..2_206_500).contains(&audio_pkt_idx);
                framer.set_fast_sim_skip_aead(skip_aead);
            }

            let next_proto_timeout = session.poll_timeout().unwrap_or(u64::MAX);
            let next_fb_rx = pending_fb_resp.as_ref().map_or(u64::MAX, |(rx, _)| *rx);
            let next_ev_ns = next_quantum_ns.min(next_proto_timeout).min(next_fb_rx);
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
                    .expect("tvOS 27.2.1 marathon timeout");
            } else {
                quantum_idx += 1;
                accum_samples += 1024;
                let n_pkts = (accum_samples / 352) as usize;
                accum_samples %= 352;
                for idx in 0..n_pkts {
                    let rem_after = (n_pkts - 1 - idx) as u64;
                    let frame_now_ns =
                        now_ns.saturating_sub(rem_after.saturating_mul(frame_dur_ns));
                    session
                        .handle_input(
                            frame_now_ns,
                            ProtocolInput::EnqueueAudioFrame {
                                payload: &compact_alac,
                                is_pcm_s16le: false,
                            },
                            &mut rng,
                        )
                        .expect("enqueue burst audio");
                    audio_pkt_idx += 1;

                    while let Some(out) = session.poll_output() {
                        match out {
                            ProtocolOutput::SendUdp {
                                channel: ChannelId::AudioControlUdp,
                                bytes,
                                ..
                            } => {
                                assert_eq!(
                                    bytes.len(),
                                    PTP_SYNC_PACKET_LEN,
                                    "must NEVER fall back to 20B 0xD4 on PTP session"
                                );
                                let sync_pkt =
                                    unpack_ptp_time_announce(&bytes).expect("ptp announce");
                                assert_eq!(sync_pkt.timeline_id, 0);
                                if sync_pkt.is_first && audio_pkt_idx > 1 {
                                    midstream_0x90_resets += 1;
                                }
                                prev_sync_playhead = Some(sync_pkt.playhead_rtp);
                                prev_sync_ptp = Some(sync_pkt.ptp_nanos);
                                latest_sync = Some(sync_pkt);
                            }
                            ProtocolOutput::SendUdp {
                                channel: ChannelId::AudioDataUdp,
                                bytes,
                                ..
                            } => {
                                let hdr = RtpHeader::unpack(&bytes).expect("audio rtp header");
                                if let Some(prev_ts) = prev_rtp_ts {
                                    assert_eq!(hdr.timestamp.wrapping_sub(prev_ts), 352);
                                }
                                if let Some(prev_sq) = prev_rtp_seq {
                                    assert_eq!(hdr.seq, prev_sq.wrapping_add(1));
                                }
                                prev_rtp_ts = Some(hdr.timestamp);
                                prev_rtp_seq = Some(hdr.seq);
                                if audio_pkt_idx >= 2_208_500 {
                                    last_wire_packet = bytes;
                                }

                                let sync_pkt = latest_sync.expect("active sync packet");
                                let rtp_lead = (hdr.timestamp.wrapping_sub(sync_pkt.playhead_rtp)
                                    as i32) as i128;
                                let target_dac_atv_ns = (sync_pkt.ptp_nanos as i128)
                                    + (rtp_lead * 1_000_000_000) / 48_000;
                                let cap_cushion_ns =
                                    target_dac_atv_ns - (true_atv_ns(frame_now_ns) as i128);
                                let arrival_margin_ns =
                                    target_dac_atv_ns - (true_atv_ns(now_ns) as i128);
                                let exact_sample_ns = audio_start_ns
                                    + (((audio_pkt_idx - 1) as u128 * 352 * 1_000_000_000_000)
                                        / 47_999_040) as u64;
                                let stream_lead_ns =
                                    target_dac_atv_ns - (true_atv_ns(exact_sample_ns) as i128);
                                let base_lead =
                                    *initial_stream_lead_ns.get_or_insert(stream_lead_ns);
                                let lead_drift_ns = (stream_lead_ns - base_lead).abs();
                                max_stream_lead_drift_ns =
                                    max_stream_lead_drift_ns.max(lead_drift_ns);
                                if now_ns.saturating_sub(audio_start_ns) >= 120_000_000_000 {
                                    let locked_base =
                                        *locked_stream_lead_ns.get_or_insert(stream_lead_ns);
                                    let locked_drift = (stream_lead_ns - locked_base).abs();
                                    max_locked_lead_drift_ns =
                                        max_locked_lead_drift_ns.max(locked_drift);
                                    assert!(
                                        locked_drift <= 2_500_000,
                                        "post-lock DAC stream lead drifted > 2.5 ms at pkt={audio_pkt_idx}: {:.3} ms",
                                        locked_drift as f64 / 1e6
                                    );
                                }
                                min_capture_cushion_ns = min_capture_cushion_ns.min(cap_cushion_ns);
                                max_capture_cushion_ns = max_capture_cushion_ns.max(cap_cushion_ns);
                                min_arrival_margin_ns =
                                    min_arrival_margin_ns.min(arrival_margin_ns);
                                max_arrival_margin_ns =
                                    max_arrival_margin_ns.max(arrival_margin_ns);
                                assert!(
                                    lead_drift_ns <= 6_500_000,
                                    "DAC stream lead drifted > 6.5 ms from initial anchor at pkt={audio_pkt_idx}: {:.3} ms",
                                    lead_drift_ns as f64 / 1e6
                                );
                                assert!(
                                    (92_000_000..=110_000_000).contains(&cap_cushion_ns),
                                    "frame-enqueue cushion drifted at pkt={audio_pkt_idx}: {:.3} ms",
                                    cap_cushion_ns as f64 / 1e6
                                );
                                assert!(
                                    (72_000_000..=110_000_000).contains(&arrival_margin_ns),
                                    "burst arrival margin underran/overran at pkt={audio_pkt_idx}: {:.3} ms",
                                    arrival_margin_ns as f64 / 1e6
                                );
                            }
                            _ => {}
                        }
                    }
                }
                continue;
            }

            while let Some(out) = session.poll_output() {
                match out {
                    ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        bytes,
                        ..
                    } => {
                        assert_eq!(
                            bytes.len(),
                            PTP_SYNC_PACKET_LEN,
                            "ClockID == 0 PTP session must NEVER emit 20B 0xD4 NTP packet"
                        );
                        let sync_pkt = unpack_ptp_time_announce(&bytes).expect("ptp 0xD7");
                        assert_eq!(sync_pkt.payload_type, PTP_PAYLOAD_TYPE);
                        assert_eq!(sync_pkt.timeline_id, 0);
                        assert!(!sync_pkt.is_first, "zero mid-stream 0x90 resets allowed");
                        periodic_0x80_d7_count += 1;
                        if let Some(prev_ph) = prev_sync_playhead {
                            let step = sync_pkt.playhead_rtp.wrapping_sub(prev_ph) as i32;
                            assert!(
                                (step - 48_000).abs() <= 16,
                                "0x80 0xD7 step out of +/-16 bound: {step}"
                            );
                        }
                        if let Some(prev_ptp) = prev_sync_ptp {
                            assert!(sync_pkt.ptp_nanos > prev_ptp);
                        }
                        prev_sync_playhead = Some(sync_pkt.playhead_rtp);
                        prev_sync_ptp = Some(sync_pkt.ptp_nanos);
                        latest_sync = Some(sync_pkt);
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("fb cseq").parse().expect("u32");
                        feedback_replies += 1;

                        let up_ns = 1_000_000 + ((feedback_replies * 179_424) % 700_000);
                        let down_ns = if feedback_replies.is_multiple_of(60) {
                            75_000_000
                        } else {
                            1_000_000 + ((feedback_replies * 271_828) % 700_000)
                        };
                        let recv_ms = (true_atv_ns(now_ns + up_ns) / 1_000_000).to_string();
                        let resp_plain = build_rtsp_bplist_200(
                            cseq,
                            &[
                                ("X-Apple-RequestReceivedTimestamp", recv_ms.as_str()),
                                ("X-Apple-ProcessingTime", "1"),
                            ],
                            None,
                        );
                        let enc_resp = srv_ctrl.encrypt_bytes(&resp_plain).expect("enc fb");
                        pending_fb_resp = Some((now_ns + up_ns + 1_000_000 + down_ns, enc_resp));
                    }
                    ProtocolOutput::Event(SessionEvent::TimingNegotiated { mode, .. }) => {
                        panic!("unexpected timing mode transition on PTP session: {mode:?}");
                    }
                    _ => {}
                }
            }
        }

        let (_, dec_tail) =
            decrypt_audio_packet(&last_wire_packet, &captured_audio_key).expect("decrypt tail pkt");
        assert!(dec_tail.ends_with(&compact_alac));
        assert_eq!(session.timing_mode(), Some(TimingMode::Ptp));
        assert_eq!(session.clock_id(), 0);
        assert_eq!(midstream_0x90_resets, 0);
        assert!(audio_pkt_idx > 2_208_000, "audio_pkt_idx={audio_pkt_idx}");
        assert!(
            periodic_0x80_d7_count >= 16_200,
            "periodic_0x80_d7_count={periodic_0x80_d7_count}"
        );
        assert!(
            feedback_replies >= 8_100,
            "feedback_replies={feedback_replies}"
        );
        assert!(
            max_stream_lead_drift_ns <= 6_500_000,
            "4.5-hour stream lead drift {:.3} ms must stay <= 6.5 ms",
            max_stream_lead_drift_ns as f64 / 1e6
        );
        assert!(
            max_locked_lead_drift_ns <= 2_500_000,
            "post-lock 4.5-hour stream lead drift {:.3} ms must stay <= 2.5 ms",
            max_locked_lead_drift_ns as f64 / 1e6
        );
        assert!(
            min_capture_cushion_ns >= 92_000_000 && max_capture_cushion_ns <= 110_000_000,
            "4.5-hour capture cushion bounds [{:.3} ms, {:.3} ms] must stay inside [92 ms, 110 ms]",
            min_capture_cushion_ns as f64 / 1e6,
            max_capture_cushion_ns as f64 / 1e6
        );
        assert!(
            min_arrival_margin_ns >= 72_000_000 && max_arrival_margin_ns <= 110_000_000,
            "4.5-hour 21.33 ms burst arrival margin [{:.3} ms, {:.3} ms] must never underrun",
            min_arrival_margin_ns as f64 / 1e6,
            max_arrival_margin_ns as f64 / 1e6
        );
    }

    #[test]
    fn test_multi_step_cipher_reprobe_handshake_without_feedback_timestamps_4_hour_zero_frozen_p_term(
    ) {
        use crate::airplay2::audio::{decrypt_audio_packet, RtpHeader};
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::ptp::PtpSyncPacket;
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };
        use crate::sans_io::DeterministicRng;

        // 4.0-HOUR (`14,400 s`) regression test verifying:
        // 1. Multi-step handshake with `>= 250 ms` video cipher reprobes (`3 x 110 ms = 330 ms`
        //    rejected cipher probes before locking `Aes128CtrStreamKey32`) where the final
        //    reprobe `SETUP` (`> 350 ms` after `OPTIONS *` anchor) carries a `+2.0 ms` transient
        //    timestamp offset that excites a large `p_term` (`>= +100,000 ppb`).
        // 2. Subsequent `POST /feedback` `200 OK` responses (`7,200` ticks across `4 hours`) OMIT
        //    `X-Apple-RequestReceivedTimestamp` completely.
        // 3. `TimingClock` decays `p_term` smoothly to `0` (`effective_rate_ppb == 0`) with exact
        //    $C^0$ phase continuity, keeping the `100 ms` receiver playout cushion locked across
        //    all `4 hours` instead of drifting `+2,160 ms` from a frozen `p_term`!
        let atv_epoch_ns: u128 = 740_000_000_000_000;
        let true_atv_ns = |mono_ns: u64| -> u64 { (atv_epoch_ns + mono_ns as u128) as u64 };

        let dev = DiscoveredDevice {
            id: "AA:BB:CC:11:22:33".to_string(),
            name: "Bedroom Display".to_string(),
            host_name: "Bedroom-Display.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62)),
            port: 7000,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
            status_flags: AirPlayStatusFlags::default(),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut rng = DeterministicRng::new(0xC0DE_BEEF_4410_0002);
        let client_sk = SigningKey::from_bytes(&[0x51u8; 32]);
        let server_sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let cred = DeviceCredential {
            device_id: dev.id.clone(),
            device_name: dev.name.clone(),
            client_uuid: "throwbeam-no-fb-ts-client".to_string(),
            client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
            client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
            device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
            paired_at_unix: 1_700_000_000,
        };

        let mut cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
        cfg.timing_protocol = TimingProtocolPreference::PtpWithNtpFallback;
        let mut session = AirPlay2Session::new(cfg);
        let _ = session.poll_output();

        let mut now_ns: TimestampNs = 1_000_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 50]),
                },
                &mut rng,
            )
            .expect("connect control");

        let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = session.poll_output() else {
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

        let srv_eph_sk = StaticSecret::from([0x71u8; 32]);
        let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
        let shared = srv_eph_sk
            .diffie_hellman(&PublicKey::from(client_eph_pub))
            .to_bytes();
        let verify_key = hkdf_sha512_32(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("verify key");

        let mut srv_sig_msg = Vec::new();
        srv_sig_msg.extend_from_slice(&srv_eph_pub);
        srv_sig_msg.extend_from_slice(b"AA:BB:CC:11:22:33");
        srv_sig_msg.extend_from_slice(&client_eph_pub);
        let srv_sig = server_sk.sign(&srv_sig_msg).to_bytes();
        let v2_plain = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, b"AA:BB:CC:11:22:33".to_vec()),
            TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
        ]);
        let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&verify_key))
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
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
        let _ = session.poll_output();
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

        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("control keys");
        let mut srv_ctrl = HapCodec::new(&s2c, &c2s);
        let mut streaming_ready = false;
        let mut latest_sync: Option<PtpSyncPacket> = None;
        let mut captured_audio_key = [0u8; 32];
        let mut video_connects = 0u32;
        let mut video_setup_count = 0u32;
        let handshake_start_ns = now_ns;

        for _ in 0..96 {
            let mut pending_video_reject = false;
            while let Some(out) = session.poll_output() {
                match out {
                    ProtocolOutput::ConnectTcp { channel, .. } => {
                        session
                            .handle_input(
                                now_ns,
                                ProtocolInput::TcpConnected {
                                    channel,
                                    local_ip: Some([192, 0, 2, 50]),
                                },
                                &mut rng,
                            )
                            .expect("tcp connected");
                        if channel == ChannelId::VideoTcp {
                            video_connects += 1;
                            if video_connects <= 3 {
                                pending_video_reject = true;
                            }
                        }
                    }
                    ProtocolOutput::BindUdp { channel } => {
                        let port = if channel == ChannelId::AudioDataUdp {
                            61030
                        } else {
                            61031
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
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        let req_tx_ns = now_ns;
                        now_ns += 3_000_000;

                        let is_video_setup = req.method.as_deref() == Some("SETUP") && cseq >= 4;
                        if is_video_setup {
                            video_setup_count += 1;
                        }
                        // Inject +2.0 ms transient timestamp offset on the final cipher-reprobe
                        // Video SETUP (>= 330 ms after OPTIONS *) to excite a strong `p_term`!
                        let extra_jitter_ms = if is_video_setup && video_setup_count == 4 {
                            2u64
                        } else {
                            0u64
                        };
                        let recv_ms = ((true_atv_ns(req_tx_ns + 1_000_000) / 1_000_000)
                            + extra_jitter_ms)
                            .to_string();
                        let ts_hdrs = [
                            ("X-Apple-RequestReceivedTimestamp", recv_ms.as_str()),
                            ("X-Apple-ProcessingTime", "1"),
                        ];
                        let reply = match req.method.as_deref() {
                            Some("SETUP") if cseq == 2 => {
                                let mut s1 = BTreeMap::new();
                                s1.insert("eventPort".to_string(), BplistValue::UInt(50001));
                                s1.insert(
                                    "timingPeerList".to_string(),
                                    BplistValue::Array(Vec::new()),
                                );
                                build_rtsp_bplist_200(cseq, &ts_hdrs, Some(&BplistValue::Dict(s1)))
                            }
                            Some("SETUP") if cseq == 3 => {
                                let parsed = parse_bplist(&req.body).expect("setup audio bplist");
                                if let Some(BplistValue::Data(k)) = parsed
                                    .as_dict()
                                    .and_then(|d| d.get("streams"))
                                    .and_then(BplistValue::as_array)
                                    .and_then(|a| a.first())
                                    .and_then(BplistValue::as_dict)
                                    .and_then(|s| s.get("shk"))
                                {
                                    captured_audio_key.copy_from_slice(&k[..32]);
                                }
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
                            Some("SETUP") => {
                                let stream = BplistValue::Dict(BTreeMap::from([
                                    ("type".to_string(), BplistValue::UInt(110)),
                                    (
                                        "dataPort".to_string(),
                                        BplistValue::UInt(50015 + u64::from(video_setup_count)),
                                    ),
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
                        let enc = srv_ctrl.encrypt_bytes(&reply).expect("enc reply");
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
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::VideoTcp,
                        bytes,
                    } => {
                        assert!(bytes.len() >= VIDEO_HEADER_SIZE);
                        let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                            .expect("unpack probe video hdr");
                        assert_eq!(hdr.network_time >> 63, 0);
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
            if pending_video_reject {
                now_ns += 110_000_000; // 110 ms per rejected video cipher attempt (`3 x 110 = 330 ms >= 250 ms`!)
                session
                    .handle_input(
                        now_ns,
                        ProtocolInput::TcpClosed {
                            channel: ChannelId::VideoTcp,
                        },
                        &mut rng,
                    )
                    .expect("video cipher probe rejected");
            } else {
                now_ns += 130_000_000;
                session
                    .handle_timeout(now_ns, &mut rng)
                    .expect("cipher probe lock timeout");
            }
        }

        assert!(streaming_ready);
        assert_eq!(
            video_setup_count, 4,
            "must exercise 3 video cipher reprobes"
        );
        assert!(
            now_ns - handshake_start_ns >= 450_000_000,
            "multi-step cipher-reprobe handshake must exceed 250 ms"
        );
        assert_eq!(
            session.negotiated_video_cipher(),
            Some(MirrorCipherMode::Aes128CtrStreamKey32)
        );
        let initial_p_term_ppb = session.clock().effective_rate_ppb();
        assert!(
            initial_p_term_ppb >= 100_000,
            "handshake jitter must excite a large initial p_term (>= 100 ppm), got {initial_p_term_ppb}"
        );

        let compact_alac = [0x20, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x07];
        let audio_start_ns = now_ns;
        let total_duration_ns: u64 = 14_400u64 * 1_000_000_000u64; // 4 FULL HOURS (14,400 s!)
        let end_ns = audio_start_ns + total_duration_ns + 10_000_000;

        let mut audio_pkt_idx: u64 = 0;
        let mut prev_sync_ptp: Option<u64> = None;
        let mut periodic_0x80_count: u64 = 0;
        let mut feedback_replies: u64 = 0;
        let mut pending_fb_resp: Option<(TimestampNs, Vec<u8>)> = None;
        let mut min_cushion_ns: i128 = i128::MAX;
        let mut max_cushion_ns: i128 = i128::MIN;
        let mut last_wire_packet: Vec<u8> = Vec::new();

        loop {
            let next_audio_ns =
                audio_start_ns + ((audio_pkt_idx as u128 * 352 * 1_000_000_000) / 44_100) as u64;
            if next_audio_ns > end_ns {
                break;
            }

            if let Some(framer) = session.audio_framer.as_mut() {
                let skip_aead = (2_000..1_802_000).contains(&audio_pkt_idx);
                framer.set_fast_sim_skip_aead(skip_aead);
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
                        .expect("feedback response without timestamp");
                }
            } else if now_ns >= next_proto_timeout {
                session
                    .handle_timeout(now_ns, &mut rng)
                    .expect("4h no-ts timeout");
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
                    .expect("enqueue audio");
                audio_pkt_idx += 1;
            }

            while let Some(out) = session.poll_output() {
                match out {
                    ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        bytes,
                        ..
                    } => {
                        assert_eq!(bytes.len(), PTP_SYNC_PACKET_LEN);
                        let sync_pkt = unpack_ptp_time_announce(&bytes).expect("ptp 0xD7");
                        if !sync_pkt.is_first {
                            periodic_0x80_count += 1;
                            if let Some(prev_ptp) = prev_sync_ptp {
                                assert!(
                                    sync_pkt.ptp_nanos > prev_ptp,
                                    "TimingClock stepped backwards"
                                );
                                let step_ns = sync_pkt.ptp_nanos - prev_ptp;
                                assert!(
                                    (999_800_000..=1_000_200_000).contains(&step_ns),
                                    "C^0 step out of bounds at tick {periodic_0x80_count}: {step_ns} ns"
                                );
                                if periodic_0x80_count >= 60 {
                                    assert_eq!(
                                        step_ns, 1_000_000_000,
                                        "once p_term decays, 1.0 s step must be exact 1,000,000,000 ns"
                                    );
                                }
                            }
                        }
                        prev_sync_ptp = Some(sync_pkt.ptp_nanos);
                        latest_sync = Some(sync_pkt);
                    }
                    ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioDataUdp,
                        bytes,
                        ..
                    } => {
                        let hdr = RtpHeader::unpack(&bytes).expect("audio rtp");
                        if audio_pkt_idx >= 1_804_000 {
                            last_wire_packet = bytes;
                        }
                        let sync_pkt = latest_sync.expect("active sync");
                        let rtp_lead =
                            (hdr.timestamp.wrapping_sub(sync_pkt.playhead_rtp) as i32) as i128;
                        let target_dac_atv_ns =
                            (sync_pkt.ptp_nanos as i128) + (rtp_lead * 1_000_000_000) / 44_100;
                        let cushion_ns = target_dac_atv_ns - (true_atv_ns(now_ns) as i128);
                        min_cushion_ns = min_cushion_ns.min(cushion_ns);
                        max_cushion_ns = max_cushion_ns.max(cushion_ns);
                        assert!(
                            (96_000_000..=104_000_000).contains(&cushion_ns),
                            "frozen p_term drifted receiver cushion outside 100ms +/- 4ms at pkt={audio_pkt_idx}: {:.3} ms",
                            cushion_ns as f64 / 1e6
                        );
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("fb cseq").parse().expect("u32");
                        feedback_replies += 1;
                        // Receiver omits X-Apple-RequestReceivedTimestamp & X-Apple-ProcessingTime!
                        let resp_plain = build_rtsp_bplist_200(cseq, &[], None);
                        let enc_resp = srv_ctrl.encrypt_bytes(&resp_plain).expect("enc fb");
                        pending_fb_resp = Some((now_ns + 3_000_000, enc_resp));
                    }
                    _ => {}
                }
            }

            if now_ns.saturating_sub(audio_start_ns) >= 60_000_000_000 {
                assert_eq!(session.clock().effective_rate_ppb(), 0);
                assert_eq!(session.clock().estimated_rate_ppb(), 0);
            }
        }

        let (_, dec_tail) =
            decrypt_audio_packet(&last_wire_packet, &captured_audio_key).expect("decrypt tail pkt");
        assert!(dec_tail.ends_with(&compact_alac));
        assert_eq!(session.clock().effective_rate_ppb(), 0);
        assert_eq!(session.clock().estimated_rate_ppb(), 0);
        assert!(audio_pkt_idx > 1_804_000, "audio_pkt_idx={audio_pkt_idx}");
        assert!(periodic_0x80_count >= 14_400);
        assert!(feedback_replies >= 7_200);
        assert!(
            min_cushion_ns >= 96_000_000 && max_cushion_ns <= 104_000_000,
            "4-hour no-feedback-timestamp cushion [{:.3} ms, {:.3} ms] must stay inside [96 ms, 104 ms]",
            min_cushion_ns as f64 / 1e6,
            max_cushion_ns as f64 / 1e6
        );
    }

    #[test]
    fn test_tvos27_2_1_unprivileged_ntp_primary_mode_4_5_hour_skew_video_coherence_and_src_port_probes(
    ) {
        use crate::airplay2::audio::{
            decrypt_audio_packet, RtpHeader, AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
        };
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::ptp::{
            unpack_ntp_time_announce, NtpSyncPacket, NTP_PAYLOAD_TYPE, NTP_SYNC_PACKET_LEN,
            NTP_TIMING_RESP_PAYLOAD_TYPE,
        };
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::airplay2::video::{
            build_synthetic_h264_test_frame, ApScreenProtocolHeader, SyntheticPatternStyle,
            VIDEO_HEADER_SIZE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };
        use crate::sans_io::DeterministicRng;

        const NTP_EPOCH_SECS: u64 = 2_208_988_800;
        let ntp_compact_to_sender_ns = |ntp: u64| -> u64 {
            let secs = (ntp >> 32).saturating_sub(NTP_EPOCH_SECS);
            let frac = ntp & 0xFFFF_FFFF;
            let frac_ns = (((frac as u128) * 1_000_000_000) >> 32) as u64;
            secs.saturating_mul(1_000_000_000).saturating_add(frac_ns)
        };
        let ns_to_ntp_compact = |ns: u64| -> u64 {
            let secs = NTP_EPOCH_SECS.saturating_add(ns / 1_000_000_000);
            let rem = ns % 1_000_000_000;
            let frac = (((rem as u128) << 32) / 1_000_000_000) as u64;
            (secs << 32) | frac
        };

        // Exact AppleTV11,1 (tvOS 27.2.1 / AirTunes/1005.13.2 at 192.0.2.50:7000) profile:
        // - Receiver hardware crystal runs +64 ppm fast vs sender CLOCK_MONOTONIC
        // - Sender PipeWire capture oscillator runs -20 ppm slow vs sender CLOCK_MONOTONIC
        //   (-84 ppm combined audio-vs-receiver skew -> previously exhausted 100 ms cushion at 20m 38s!)
        // - POST /feedback omits X-Apple-RequestReceivedTimestamp (invariant 309 B reply)
        let atv_epoch_ns: u128 = 612_000_000_000_000;
        let true_atv_ns = |mono_ns: u64| -> u64 {
            (atv_epoch_ns + ((mono_ns as u128) * 1_000_064_000) / 1_000_000_000) as u64
        };

        let dev = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:01".to_string(),
            name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            port: 7000,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
            status_flags: AirPlayStatusFlags::default(),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut rng = DeterministicRng::new(0x0D2D_30D4_2721_1238);
        let client_sk = SigningKey::from_bytes(&[0x51u8; 32]);
        let server_sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let cred = DeviceCredential {
            device_id: dev.id.clone(),
            device_name: dev.name.clone(),
            client_uuid: "throwbeam-unpriv-ntp-primary".to_string(),
            client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
            client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
            device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
            paired_at_unix: 1_700_000_000,
        };

        // Default AirPlay2SessionConfig::new -> TimingProtocolPreference::NtpWithPtpFallback.
        let cfg = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
        assert_eq!(
            cfg.timing_protocol,
            TimingProtocolPreference::NtpWithPtpFallback
        );
        assert!(cfg.preferred_video_cipher.is_none());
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

        let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = session.poll_output() else {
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

        let srv_eph_sk = StaticSecret::from([0x81u8; 32]);
        let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
        let shared = srv_eph_sk
            .diffie_hellman(&PublicKey::from(client_eph_pub))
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
        let srv_sig = server_sk.sign(&srv_sig_msg).to_bytes();
        let v2_plain = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
            TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
        ]);
        let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&verify_key))
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                v2_plain.as_slice(),
            )
            .expect("enc v2");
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
        let _ = session.poll_output();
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

        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("control keys");
        let mut srv_ctrl = HapCodec::new(&s2c, &c2s);

        // Receiver NTP client discipline state: tracks sender Q32.32 timeline -> true_atv_ns
        let mut atv_ntp_anchor: Option<(u64, u64)> = None; // (sender_ns, atv_ns)
        let mut atv_first_anchor: Option<(u64, u64)> = None;
        let mut atv_rate_fp: u128 = 1_000_000_000; // atv_ns per 1e9 sender_ns (converges to 1_000_064_000)

        let local_timing_port: u16 = 61400;
        let atv_timing_src_port: u16 = 59123; // Distinct from audioControlPort 53466!
        let atv_audio_ctrl_probe_port: u16 = 59888;
        let mut timing_udp_bound_before_phase1 = false;
        let mut phase1_setup_seen = false;
        let mut phase1_probes_answered = 0u64;
        let mut streaming_ready = false;
        let mut latest_sync: Option<NtpSyncPacket> = None;
        let mut captured_audio_key = [0u8; 32];
        let mut probe_video_hdrs: Vec<ApScreenProtocolHeader> = Vec::new();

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
                        let port = match channel {
                            ChannelId::TimingUdp => {
                                assert!(
                                    !phase1_setup_seen,
                                    "TimingUdp MUST be pre-bound before Phase 1 Control SETUP"
                                );
                                timing_udp_bound_before_phase1 = true;
                                local_timing_port
                            }
                            ChannelId::AudioDataUdp => 61040,
                            _ => 61041,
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
                        port,
                        bytes,
                    } => {
                        assert_eq!(port, 53466);
                        assert_eq!(
                            bytes.len(),
                            NTP_SYNC_PACKET_LEN,
                            "NTP session must emit 20-byte 0xD4 TimeAnnounce"
                        );
                        assert_eq!(bytes[1], NTP_PAYLOAD_TYPE);
                        latest_sync = Some(unpack_ntp_time_announce(&bytes).expect("ntp startup"));
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        let req_tx_ns = now_ns;
                        let recv_ms = (true_atv_ns(req_tx_ns + 1_000_000) / 1_000_000).to_string();
                        now_ns += 3_000_000;
                        let ts_hdrs = [
                            ("X-Apple-RequestReceivedTimestamp", recv_ms.as_str()),
                            ("X-Apple-ProcessingTime", "1"),
                        ];
                        let reply = match req.method.as_deref() {
                            Some("SETUP") if cseq == 2 => {
                                phase1_setup_seen = true;
                                assert!(timing_udp_bound_before_phase1);
                                let p1 = parse_bplist(&req.body).expect("phase 1 bplist");
                                let d = p1.as_dict().expect("phase 1 dict");
                                assert_eq!(
                                    d.get("timingProtocol").and_then(BplistValue::as_str),
                                    Some("NTP")
                                );
                                assert_eq!(
                                    d.get("timingPort").and_then(BplistValue::as_u64),
                                    Some(u64::from(local_timing_port))
                                );
                                assert_eq!(
                                    d.get("name").and_then(BplistValue::as_str),
                                    Some("ThrowBeam")
                                );
                                // Strict invariant: zero PTP peer leakage -> zero :319/:320 traffic!
                                assert!(
                                    !d.contains_key("timingPeerInfo"),
                                    "NTP Phase 1 SETUP must omit timingPeerInfo"
                                );
                                assert!(
                                    !d.contains_key("timingPeerList"),
                                    "NTP Phase 1 SETUP must omit timingPeerList"
                                );

                                // BEFORE replying 200 OK to Phase 1 SETUP (and BEFORE audioControlPort
                                // exists!), tvOS sends 0xD2 / 0x52 NTP timing probes to `timingPort`
                                // from its ephemeral UDP `src_port = 59123`.
                                for (seq, pt) in [(1u16, 0xD2u8), (2u16, 0x52u8)] {
                                    let probe_tx_ns = now_ns;
                                    let t1_atv = true_atv_ns(probe_tx_ns);
                                    let t1_comp = ns_to_ntp_compact(t1_atv);
                                    let mut probe = [0u8; 32];
                                    probe[0] = 0x80;
                                    probe[1] = pt;
                                    probe[2..4].copy_from_slice(&seq.to_be_bytes());
                                    probe[24..32].copy_from_slice(&t1_comp.to_be_bytes());
                                    now_ns += 1_000_000;
                                    let probe_rx_mono = now_ns;
                                    session
                                        .handle_input(
                                            probe_rx_mono,
                                            ProtocolInput::UdpDatagram {
                                                channel: ChannelId::TimingUdp,
                                                src_port: atv_timing_src_port,
                                                data: &probe,
                                            },
                                            &mut rng,
                                        )
                                        .expect("handle Phase 1 0xD2 probe");
                                    let Some(ProtocolOutput::SendUdp {
                                        channel: ChannelId::TimingUdp,
                                        port: reply_port,
                                        bytes: d3,
                                    }) = session.poll_output()
                                    else {
                                        panic!("expected immediate Phase 1 0xD3 on TimingUdp");
                                    };
                                    assert_eq!(
                                        reply_port, atv_timing_src_port,
                                        "Phase 1 0xD3 must return to receiver src_port, never dropped or misrouted"
                                    );
                                    assert_eq!(d3.len(), 32);
                                    assert_eq!(d3[1], NTP_TIMING_RESP_PAYLOAD_TYPE);
                                    assert_eq!(&d3[2..4], &seq.to_be_bytes());
                                    assert_eq!(&d3[8..16], &t1_comp.to_be_bytes());
                                    let t2_comp =
                                        u64::from_be_bytes(d3[16..24].try_into().expect("8B"));
                                    let t2_sender_ns = ntp_compact_to_sender_ns(t2_comp);
                                    now_ns += 1_000_000;
                                    let t4_atv = true_atv_ns(now_ns);
                                    let mid_atv_ns = (t1_atv + t4_atv) / 2;
                                    atv_first_anchor.get_or_insert((t2_sender_ns, mid_atv_ns));
                                    atv_ntp_anchor = Some((t2_sender_ns, mid_atv_ns));
                                    phase1_probes_answered += 1;
                                }

                                let mut s1 = BTreeMap::new();
                                s1.insert("eventPort".to_string(), BplistValue::UInt(50001));
                                build_rtsp_bplist_200(cseq, &ts_hdrs, Some(&BplistValue::Dict(s1)))
                            }
                            Some("SETUP") if cseq == 3 => {
                                let parsed = parse_bplist(&req.body).expect("setup audio bplist");
                                if let Some(BplistValue::Data(k)) = parsed
                                    .as_dict()
                                    .and_then(|d| d.get("streams"))
                                    .and_then(BplistValue::as_array)
                                    .and_then(|a| a.first())
                                    .and_then(BplistValue::as_dict)
                                    .and_then(|s| s.get("shk"))
                                {
                                    captured_audio_key.copy_from_slice(&k[..32]);
                                }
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
                        let enc = srv_ctrl.encrypt_bytes(&reply).expect("enc reply");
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
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::VideoTcp,
                        bytes,
                    } => {
                        assert!(bytes.len() >= VIDEO_HEADER_SIZE);
                        let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                            .expect("unpack probe video hdr");
                        assert_eq!(hdr.network_time >> 63, 0);
                        probe_video_hdrs.push(hdr);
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
        assert_eq!(phase1_probes_answered, 2);
        assert_eq!(session.timing_mode(), Some(TimingMode::Ntp));
        assert_eq!(session.clock_id(), 0);
        assert_eq!(session.local_timing_port(), local_timing_port);
        assert!(session.clock().is_sender_master());
        assert_eq!(session.clock().estimated_rate_ppb(), 0);
        assert_eq!(session.clock().effective_rate_ppb(), 0);
        assert_eq!(
            probe_video_hdrs.len(),
            2,
            "cipher probe must emit CodecData + IDR"
        );
        assert_eq!(probe_video_hdrs[0].payload_type, PAYLOAD_TYPE_CODEC_DATA);
        assert_eq!(probe_video_hdrs[1].payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(probe_video_hdrs[1].timeline_id, 0);
        assert_eq!(
            probe_video_hdrs[0].network_time, probe_video_hdrs[1].network_time,
            "cipher-probe CodecData and IDR must share identical boot-relative network_time"
        );

        // Verify spurious ClockID updates on EventTcp and AudioControlUdp are ignored in NTP mode!
        let (_, srv_ev_write) =
            crate::airplay2::hap::derive_hap_event_keys(&shared).expect("event keys");
        let mut srv_ev = HapCodec::new(&srv_ev_write, &[0u8; 32]);
        let ev_plist = encode_bplist(&BplistValue::Dict(BTreeMap::from([
            (
                "type".to_string(),
                BplistValue::String("updateTimingPeerInfo".to_string()),
            ),
            (
                "ClockID".to_string(),
                BplistValue::UInt(0xDEAD_BEEF_CAFE_BABE),
            ),
        ])));
        let mut ev_req = format!(
            "POST /command RTSP/1.0\r\nCSeq: 99\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            ev_plist.len()
        )
        .into_bytes();
        ev_req.extend_from_slice(&ev_plist);
        let ev_wire = srv_ev.encrypt_bytes(&ev_req).expect("enc event");
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::EventTcp,
                    data: &ev_wire,
                },
                &mut rng,
            )
            .expect("handle spurious EventTcp ClockID");
        let spurious_d7 =
            pack_ptp_time_announce(43_200, 999_000_000, 48_000, 0xDEAD_BEEF_CAFE_BABE, false);
        session
            .handle_input(
                now_ns,
                ProtocolInput::UdpDatagram {
                    channel: ChannelId::AudioControlUdp,
                    src_port: 53466,
                    data: &spurious_d7,
                },
                &mut rng,
            )
            .expect("handle spurious 0xD7 on AudioControlUdp");
        while session.poll_output().is_some() {}
        assert_eq!(session.clock_id(), 0);
        assert_eq!(session.clock().timeline_id(), 0);
        assert_eq!(session.timing_mode(), Some(TimingMode::Ntp));

        let synth_video =
            build_synthetic_h264_test_frame(320, 192, 0, SyntheticPatternStyle::CompactGrayI16x16);
        let avcc_rec = synth_video.avcc_record();
        let avcc_idr = synth_video.avcc_idr_au();
        session
            .send_codec_data_for_pts(now_ns, now_ns, &avcc_rec)
            .expect("send codec data");
        session
            .handle_input(
                now_ns,
                ProtocolInput::EnqueueVideoFrame {
                    payload: &avcc_idr,
                    is_keyframe: true,
                    pts_ns: now_ns,
                    width: 320,
                    height: 192,
                },
                &mut rng,
            )
            .expect("send initial paired IDR");
        let mut init_vid_hdrs = Vec::new();
        while let Some(out) = session.poll_output() {
            if let ProtocolOutput::SendTcp {
                channel: ChannelId::VideoTcp,
                bytes,
            } = out
            {
                let h =
                    ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE]).expect("init hdr");
                assert_eq!(h.network_time >> 63, 0);
                init_vid_hdrs.push(h);
            }
        }
        assert_eq!(init_vid_hdrs.len(), 2);
        assert_eq!(init_vid_hdrs[0].network_time, init_vid_hdrs[1].network_time);
        assert_eq!(init_vid_hdrs[1].timeline_id, 0);

        let compact_alac = [0x20, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x07];
        let frame_dur_ns = session.audio_frame_duration_ns();
        let audio_start_ns = now_ns;
        let total_duration_ns: u64 = 16_200u64 * 1_000_000_000u64; // 4.5 FULL HOURS (16,200 s!)
        let end_ns = audio_start_ns + total_duration_ns + 50_000_000;

        let mut quantum_idx: u64 = 0;
        let mut accum_samples: u64 = 0;
        let mut audio_pkt_idx: u64 = 0;
        let mut prev_rtp_ts: Option<u32> = None;
        let mut prev_rtp_seq: Option<u16> = None;
        let mut prev_sync_playhead: Option<u32> = None;
        let mut prev_sync_ntp: Option<u64> = None;
        let mut midstream_0x90_resets: u64 = 0;
        let mut periodic_0x80_d4_count: u64 = 0;
        let mut feedback_replies: u64 = 0;
        let mut ntp_probes_sent: u64 = 0;
        let mut audio_ctrl_ntp_probes_answered: u64 = 0;
        let mut video_frames_checked: u64 = 0;
        let mut next_ntp_probe_ns = audio_start_ns + 1_500_000_000;
        let mut next_video_check_ns = audio_start_ns + 5_250_000_000;
        let mut pending_fb_resp: Option<(TimestampNs, Vec<u8>)> = None;
        let mut min_capture_cushion_ns: i128 = i128::MAX;
        let mut max_capture_cushion_ns: i128 = i128::MIN;
        let mut min_arrival_margin_ns: i128 = i128::MAX;
        let mut max_arrival_margin_ns: i128 = i128::MIN;
        let mut last_wire_packet: Vec<u8> = Vec::new();

        let map_ntp_to_atv_ns =
            |ntp_comp: u64, anchor: Option<(u64, u64)>, rate_fp: u128| -> i128 {
                let s_ns = ntp_compact_to_sender_ns(ntp_comp);
                let (anc_s, anc_atv) = anchor.expect("receiver NTP anchor");
                let delta_s = (s_ns as i128) - (anc_s as i128);
                (anc_atv as i128) + (delta_s * (rate_fp as i128)) / 1_000_000_000
            };

        loop {
            // 1024-sample PipeWire quantum every ~21.3338 ms at 48,000 Hz * (1 - 20 ppm) = 47,999.04 Hz
            let next_quantum_ns = audio_start_ns
                + (((quantum_idx + 1) as u128 * 1024 * 1_000_000_000_000) / 47_999_040) as u64;
            if next_quantum_ns > end_ns {
                break;
            }

            if let Some(framer) = session.audio_framer.as_mut() {
                let skip_aead = (2_000..2_206_500).contains(&audio_pkt_idx);
                framer.set_fast_sim_skip_aead(skip_aead);
            }

            let next_proto_timeout = session.poll_timeout().unwrap_or(u64::MAX);
            let next_fb_rx = pending_fb_resp.as_ref().map_or(u64::MAX, |(rx, _)| *rx);
            let next_ev_ns = next_quantum_ns
                .min(next_proto_timeout)
                .min(next_fb_rx)
                .min(next_ntp_probe_ns)
                .min(next_video_check_ns);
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
            } else if now_ns >= next_ntp_probe_ns {
                ntp_probes_sent += 1;
                next_ntp_probe_ns += 3_000_000_000; // 3.0 s tvOS NTP probe interval
                let up_ns = 1_000_000 + ((ntp_probes_sent * 137_171) % 500_000);
                let is_wifi_spike = ntp_probes_sent.is_multiple_of(40);
                let down_ns = if is_wifi_spike {
                    65_000_000
                } else {
                    1_000_000 + ((ntp_probes_sent * 219_777) % 500_000)
                };
                let t1_atv = true_atv_ns(now_ns);
                let t1_comp = ns_to_ntp_compact(t1_atv);
                let mut probe = [0u8; 32];
                probe[0] = 0x80;
                probe[1] = 0xD2;
                probe[2..4].copy_from_slice(&(ntp_probes_sent as u16).to_be_bytes());
                probe[24..32].copy_from_slice(&t1_comp.to_be_bytes());

                // Every 20th probe arrives on AudioControlUdp from a distinct src_port to verify
                // both TimingUdp and AudioControlUdp preserve and answer peer `src_port`!
                let on_audio_ctrl = ntp_probes_sent.is_multiple_of(20);
                let (ch, src_p) = if on_audio_ctrl {
                    (ChannelId::AudioControlUdp, atv_audio_ctrl_probe_port)
                } else {
                    (ChannelId::TimingUdp, atv_timing_src_port)
                };
                let sender_rx_ns = now_ns + up_ns;
                session
                    .handle_input(
                        sender_rx_ns,
                        ProtocolInput::UdpDatagram {
                            channel: ch,
                            src_port: src_p,
                            data: &probe,
                        },
                        &mut rng,
                    )
                    .expect("handle in-session 0xD2");
                let mut got_d3 = None;
                while let Some(out) = session.poll_output() {
                    if let ProtocolOutput::SendUdp {
                        channel: out_ch,
                        port: out_port,
                        bytes,
                    } = out
                    {
                        if bytes.len() == 32 && bytes[1] == NTP_TIMING_RESP_PAYLOAD_TYPE {
                            assert_eq!(out_ch, ch);
                            assert_eq!(
                                out_port, src_p,
                                "0xD3 must always return to probing peer src_port"
                            );
                            assert_eq!(
                                &bytes[2..4],
                                &probe[2..4],
                                "0xD3 must echo exact 16-bit sequence number from 0xD2 probe"
                            );
                            assert_eq!(&bytes[8..16], &t1_comp.to_be_bytes());
                            if on_audio_ctrl {
                                audio_ctrl_ntp_probes_answered += 1;
                            }
                            got_d3 = Some(bytes);
                        }
                    }
                }
                let d3 = got_d3.expect("0xD3 reply emitted");
                if !is_wifi_spike {
                    let t2_comp = u64::from_be_bytes(d3[16..24].try_into().expect("8B"));
                    let t2_sender_ns = ntp_compact_to_sender_ns(t2_comp);
                    let t4_atv = true_atv_ns(sender_rx_ns + down_ns);
                    let mid_atv_ns = (t1_atv + t4_atv) / 2;
                    if let Some((s0, a0)) = atv_first_anchor {
                        let span_s = t2_sender_ns.saturating_sub(s0);
                        if span_s >= 6_000_000_000 {
                            let span_a = mid_atv_ns.saturating_sub(a0);
                            atv_rate_fp = ((span_a as u128) * 1_000_000_000) / (span_s as u128);
                        }
                    }
                    atv_ntp_anchor = Some((t2_sender_ns, mid_atv_ns));
                }
                continue;
            } else if now_ns >= next_video_check_ns {
                next_video_check_ns += 10_000_000_000;
                let emit_codec_pair = video_frames_checked.is_multiple_of(10);
                if emit_codec_pair {
                    session
                        .send_codec_data_for_pts(now_ns, now_ns, &avcc_rec)
                        .expect("periodic codec data");
                }
                session
                    .handle_input(
                        now_ns,
                        ProtocolInput::EnqueueVideoFrame {
                            payload: &avcc_idr,
                            is_keyframe: true,
                            pts_ns: now_ns,
                            width: 320,
                            height: 192,
                        },
                        &mut rng,
                    )
                    .expect("enqueue video frame");
                if emit_codec_pair {
                    session
                        .send_video_heartbeat(now_ns)
                        .expect("periodic video heartbeat");
                }
                let mut pair_codec_ntp: Option<u64> = None;
                while let Some(out) = session.poll_output() {
                    if let ProtocolOutput::SendTcp {
                        channel: ChannelId::VideoTcp,
                        bytes,
                    } = out
                    {
                        assert!(bytes.len() >= VIDEO_HEADER_SIZE);
                        let vhdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                            .expect("unpack video header");
                        assert_eq!(
                            vhdr.network_time >> 63,
                            0,
                            "streamType=110 network_time must NEVER carry 1900-epoch bit 63"
                        );
                        let expected_vid_ntp = session.clock().video_ntp_compact_for_pts(now_ns);
                        assert!(
                            vhdr.network_time.abs_diff(expected_vid_ntp) <= 8,
                            "video network_time Q32.32 must match sender boot-relative domain"
                        );
                        let d4_at_now = session.clock().ntp_compact_for_pts(now_ns);
                        assert_eq!(
                            (d4_at_now >> 32) - (vhdr.network_time >> 32),
                            NTP_EPOCH_SECS,
                            "0xD3/0xD4 and video network_time must differ by exact 2,208,988,800s RFC 5905 epoch"
                        );
                        if let Some(sync_pkt) = latest_sync {
                            assert_eq!(
                                (sync_pkt.ntp_compact >> 32) - (vhdr.network_time >> 32),
                                NTP_EPOCH_SECS,
                                "0xD4 ntp_compact minus 2,208,988,800s must match video network_time (0.000s offset)"
                            );
                        }
                        match vhdr.payload_type {
                            PAYLOAD_TYPE_CODEC_DATA => {
                                pair_codec_ntp = Some(vhdr.network_time);
                            }
                            PAYLOAD_TYPE_VIDEO => {
                                assert_eq!(vhdr.timeline_id, 0);
                                if let Some(c_ntp) = pair_codec_ntp.take() {
                                    assert_eq!(
                                        c_ntp, vhdr.network_time,
                                        "CodecData + IDR pair must carry identical network_time"
                                    );
                                }
                                video_frames_checked += 1;
                            }
                            PAYLOAD_TYPE_HEARTBEAT => {
                                assert_eq!(vhdr.timeline_id, 0);
                            }
                            other => panic!("unexpected video payload type: {other}"),
                        }
                    }
                }
                continue;
            } else if now_ns >= next_proto_timeout {
                session
                    .handle_timeout(now_ns, &mut rng)
                    .expect("ntp marathon timeout");
            } else {
                quantum_idx += 1;
                accum_samples += 1024;
                let n_pkts = (accum_samples / 352) as usize;
                accum_samples %= 352;
                for idx in 0..n_pkts {
                    let rem_after = (n_pkts - 1 - idx) as u64;
                    let frame_now_ns =
                        now_ns.saturating_sub(rem_after.saturating_mul(frame_dur_ns));
                    session
                        .handle_input(
                            frame_now_ns,
                            ProtocolInput::EnqueueAudioFrame {
                                payload: &compact_alac,
                                is_pcm_s16le: false,
                            },
                            &mut rng,
                        )
                        .expect("enqueue burst audio");
                    audio_pkt_idx += 1;

                    while let Some(out) = session.poll_output() {
                        match out {
                            ProtocolOutput::SendUdp {
                                channel: ChannelId::AudioControlUdp,
                                bytes,
                                ..
                            } => {
                                assert_eq!(bytes.len(), NTP_SYNC_PACKET_LEN);
                                let sync_pkt =
                                    unpack_ntp_time_announce(&bytes).expect("ntp announce");
                                if sync_pkt.is_first && audio_pkt_idx > 1 {
                                    midstream_0x90_resets += 1;
                                }
                                prev_sync_playhead = Some(sync_pkt.playhead_rtp);
                                prev_sync_ntp = Some(sync_pkt.ntp_compact);
                                latest_sync = Some(sync_pkt);
                            }
                            ProtocolOutput::SendUdp {
                                channel: ChannelId::AudioDataUdp,
                                bytes,
                                ..
                            } => {
                                let hdr = RtpHeader::unpack(&bytes).expect("audio rtp header");
                                if let Some(prev_ts) = prev_rtp_ts {
                                    assert_eq!(hdr.timestamp.wrapping_sub(prev_ts), 352);
                                }
                                if let Some(prev_sq) = prev_rtp_seq {
                                    assert_eq!(hdr.seq, prev_sq.wrapping_add(1));
                                }
                                prev_rtp_ts = Some(hdr.timestamp);
                                prev_rtp_seq = Some(hdr.seq);
                                if audio_pkt_idx >= 2_208_500 {
                                    last_wire_packet = bytes;
                                }

                                let sync_pkt = latest_sync.expect("active 0xD4 sync packet");
                                let sync_atv_ns = map_ntp_to_atv_ns(
                                    sync_pkt.ntp_compact,
                                    atv_ntp_anchor,
                                    atv_rate_fp,
                                );
                                let rtp_lead = (hdr.timestamp.wrapping_sub(sync_pkt.playhead_rtp)
                                    as i32) as i128;
                                let target_dac_atv_ns =
                                    sync_atv_ns + (rtp_lead * 1_000_000_000) / 48_000;
                                let cap_cushion_ns =
                                    target_dac_atv_ns - (true_atv_ns(frame_now_ns) as i128);
                                let arrival_margin_ns =
                                    target_dac_atv_ns - (true_atv_ns(now_ns) as i128);
                                min_capture_cushion_ns = min_capture_cushion_ns.min(cap_cushion_ns);
                                max_capture_cushion_ns = max_capture_cushion_ns.max(cap_cushion_ns);
                                min_arrival_margin_ns =
                                    min_arrival_margin_ns.min(arrival_margin_ns);
                                max_arrival_margin_ns =
                                    max_arrival_margin_ns.max(arrival_margin_ns);
                                assert!(
                                    (92_000_000..=108_000_000).contains(&cap_cushion_ns),
                                    "NTP frame-enqueue cushion drifted at pkt={audio_pkt_idx}: {:.3} ms",
                                    cap_cushion_ns as f64 / 1e6
                                );
                                assert!(
                                    (72_000_000..=108_000_000).contains(&arrival_margin_ns),
                                    "NTP burst arrival margin underran/overran at pkt={audio_pkt_idx}: {:.3} ms",
                                    arrival_margin_ns as f64 / 1e6
                                );
                            }
                            _ => {}
                        }
                    }
                }
                continue;
            }

            while let Some(out) = session.poll_output() {
                match out {
                    ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        bytes,
                        ..
                    } => {
                        assert_eq!(bytes.len(), NTP_SYNC_PACKET_LEN);
                        let sync_pkt = unpack_ntp_time_announce(&bytes).expect("ntp 0xD4");
                        assert_eq!(sync_pkt.payload_type, NTP_PAYLOAD_TYPE);
                        assert!(!sync_pkt.is_first, "zero mid-stream 0x90 resets allowed");
                        periodic_0x80_d4_count += 1;
                        if let Some(prev_ph) = prev_sync_playhead {
                            let step = sync_pkt.playhead_rtp.wrapping_sub(prev_ph) as i32;
                            assert!(
                                (step - 48_000).abs() <= 16,
                                "0x80 0xD4 step out of +/-16 bound: {step}"
                            );
                        }
                        if let Some(prev_ntp) = prev_sync_ntp {
                            assert!(sync_pkt.ntp_compact > prev_ntp);
                        }
                        prev_sync_playhead = Some(sync_pkt.playhead_rtp);
                        prev_sync_ntp = Some(sync_pkt.ntp_compact);
                        latest_sync = Some(sync_pkt);
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        assert_eq!(
                            req.method.as_deref(),
                            Some("POST"),
                            "NTP master mode must NEVER emit in-session OPTIONS * slew probes"
                        );
                        let cseq: u32 = req.header("cseq").expect("fb cseq").parse().expect("u32");
                        feedback_replies += 1;
                        // Exact tvOS 27.2.1 behavior: POST /feedback 200 OK omits X-Apple-RequestReceivedTimestamp!
                        let resp_plain = build_rtsp_bplist_200(cseq, &[], None);
                        let enc_resp = srv_ctrl.encrypt_bytes(&resp_plain).expect("enc fb");
                        pending_fb_resp = Some((now_ns + 2_500_000, enc_resp));
                    }
                    _ => {}
                }
            }
        }

        // Verify sender TimingClock stayed 100% unslewed across all 4.5 hours
        assert!(session.clock().is_sender_master());
        assert_eq!(session.clock().estimated_rate_ppb(), 0);
        assert_eq!(session.clock().effective_rate_ppb(), 0);
        assert_eq!(
            session.rtsp().expect("rtsp").options_probe_count(),
            0,
            "NTP mode must emit 0 in-session OPTIONS * probes"
        );

        let (_, dec_tail) =
            decrypt_audio_packet(&last_wire_packet, &captured_audio_key).expect("decrypt tail pkt");
        assert!(dec_tail.ends_with(&compact_alac));
        assert_eq!(session.timing_mode(), Some(TimingMode::Ntp));
        assert_eq!(midstream_0x90_resets, 0);
        assert!(audio_pkt_idx > 2_208_000, "audio_pkt_idx={audio_pkt_idx}");
        assert!(periodic_0x80_d4_count >= 16_200);
        assert!(feedback_replies >= 8_100);
        assert!(ntp_probes_sent >= 5_390);
        assert!(audio_ctrl_ntp_probes_answered >= 260);
        assert!(video_frames_checked >= 1_615);
        assert!(session.ntp_timing_responses_sent() >= 5_392);
        assert!(
            min_capture_cushion_ns >= 92_000_000 && max_capture_cushion_ns <= 108_000_000,
            "4.5-hour NTP capture cushion [{:.3} ms, {:.3} ms] must stay inside [92 ms, 108 ms]",
            min_capture_cushion_ns as f64 / 1e6,
            max_capture_cushion_ns as f64 / 1e6
        );
        assert!(
            min_arrival_margin_ns >= 72_000_000 && max_arrival_margin_ns <= 108_000_000,
            "4.5-hour NTP burst arrival margin [{:.3} ms, {:.3} ms] must never underrun",
            min_arrival_margin_ns as f64 / 1e6,
            max_arrival_margin_ns as f64 / 1e6
        );

        // Verify graceful Dual TEARDOWN closes TimingUdp cleanly!
        session
            .handle_input(now_ns, ProtocolInput::RequestTeardown, &mut rng)
            .expect("teardown");
        let mut closed_timing_udp = false;
        let mut td_outs = drain_all_outputs(&mut session);
        for _ in 0..2 {
            let td_tx = take_tcp_bytes(&td_outs, ChannelId::ControlTcp);
            let req = decode_single_http(&hap_decrypt_all(&mut srv_ctrl, &td_tx));
            let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
            let resp = srv_ctrl
                .encrypt_bytes(&build_rtsp_bplist_200(cseq, &[], None))
                .expect("enc td");
            now_ns += 1_000_000;
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &resp,
                    },
                    &mut rng,
                )
                .expect("td resp");
            td_outs = drain_all_outputs(&mut session);
            if td_outs.contains(&ProtocolOutput::CloseChannel {
                channel: ChannelId::TimingUdp,
            }) {
                closed_timing_udp = true;
            }
        }
        assert!(
            closed_timing_udp,
            "Dual TEARDOWN must close ChannelId::TimingUdp"
        );
        assert!(session.is_closed());
    }

    #[test]
    fn test_tvos27_2_1_ntp_rejected_ptp_fallback_and_in_session_options_locks_64ppm_skew_across_4_5_hours(
    ) {
        use crate::airplay2::audio::{
            decrypt_audio_packet, RtpHeader, AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
        };
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::ptp::PtpSyncPacket;
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };
        use crate::sans_io::DeterministicRng;

        // ====================================================================
        // Part A: 4.5-HOUR (`16,200 s`) regression test closing the `0.000 ppm`
        // test hole when `POST /feedback` omits `X-Apple-RequestReceivedTimestamp`:
        // - Default `NtpWithPtpFallback` tries Phase 1 `"NTP"` (`CSeq 2`) -> rejected with `461`.
        // - Closes `TimingUdp` and seamlessly retries Phase 1 `"PTP"` (`CSeq 3`) on the exact same
        //   RTSP session URI (`ClockID == 0`, empty `timingPeerList`, `0` bytes on `EventTcp`).
        // - Receiver crystal runs `+64 ppm` fast vs sender `CLOCK_MONOTONIC` while PipeWire runs
        //   `-20 ppm` slow (`-84 ppm` combined skew!).
        // - Every `2.0 s` `POST /feedback` omits `X-Apple-RequestReceivedTimestamp`!
        // - Staggered `4.0 s` in-session `OPTIONS *` probes carry ms-quantized receiver timestamps
        //   (plus 75 ms Wi-Fi burst spikes every 2 min) and lock `freq_ppb` to `+64 ppm` in < 60 s!
        // ====================================================================
        let atv_epoch_ns: u128 = 740_000_000_000_000;
        let true_atv_ns = |mono_ns: u64| -> u64 {
            (atv_epoch_ns + ((mono_ns as u128) * 1_000_064_000) / 1_000_000_000) as u64
        };

        let dev = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:01".to_string(),
            name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            port: 7000,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
            status_flags: AirPlayStatusFlags::default(),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut rng = DeterministicRng::new(0xFA11_BACC_0064_1238);
        let client_sk = SigningKey::from_bytes(&[0x73u8; 32]);
        let server_sk = SigningKey::from_bytes(&[0x83u8; 32]);
        let cred = DeviceCredential {
            device_id: dev.id.clone(),
            device_name: dev.name.clone(),
            client_uuid: "throwbeam-ntp-to-ptp-fallback-64ppm".to_string(),
            client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
            client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
            device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
            paired_at_unix: 1_700_000_000,
        };

        let cfg =
            AirPlay2SessionConfig::new(dev.clone(), AirPlay2Auth::PairedCredential(cred.clone()));
        assert_eq!(
            cfg.timing_protocol,
            TimingProtocolPreference::NtpWithPtpFallback
        );
        assert!(cfg.preferred_video_cipher.is_none());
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

        let Some(ProtocolOutput::SendTcp { bytes: v1_wire, .. }) = session.poll_output() else {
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

        let srv_eph_sk = StaticSecret::from([0x93u8; 32]);
        let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
        let shared = srv_eph_sk
            .diffie_hellman(&PublicKey::from(client_eph_pub))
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
        let srv_sig = server_sk.sign(&srv_sig_msg).to_bytes();
        let v2_plain = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
            TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
        ]);
        let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&verify_key))
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                v2_plain.as_slice(),
            )
            .expect("enc v2");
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
        let _ = session.poll_output();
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

        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("control keys");
        let mut srv_ctrl = HapCodec::new(&s2c, &c2s);
        let mut streaming_ready = false;
        let mut latest_sync: Option<PtpSyncPacket> = None;
        let mut captured_audio_key = [0u8; 32];
        let mut ntp_setup_uri: Option<String> = None;
        let mut closed_timing_udp_on_fallback = false;
        let mut ptp_probe_hdrs: Vec<ApScreenProtocolHeader> = Vec::new();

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
                        let port = match channel {
                            ChannelId::TimingUdp => 61410,
                            ChannelId::AudioDataUdp => 61420,
                            _ => 61421,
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
                    ProtocolOutput::CloseChannel {
                        channel: ChannelId::TimingUdp,
                    } => {
                        closed_timing_udp_on_fallback = true;
                    }
                    ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        bytes,
                        ..
                    } => {
                        assert_eq!(bytes.len(), PTP_SYNC_PACKET_LEN);
                        assert_eq!(bytes[1], PTP_PAYLOAD_TYPE);
                        latest_sync = Some(unpack_ptp_time_announce(&bytes).expect("ptp startup"));
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        let req_tx_ns = now_ns;
                        let recv_ms = (true_atv_ns(req_tx_ns + 1_000_000) / 1_000_000).to_string();
                        now_ns += 3_000_000;
                        let ts_hdrs = [
                            ("X-Apple-RequestReceivedTimestamp", recv_ms.as_str()),
                            ("X-Apple-ProcessingTime", "1"),
                        ];
                        let reply = match req.method.as_deref() {
                            Some("SETUP") if cseq == 2 => {
                                let p1 = parse_bplist(&req.body).expect("phase 1 ntp bplist");
                                let d = p1.as_dict().expect("dict");
                                assert_eq!(
                                    d.get("timingProtocol").and_then(BplistValue::as_str),
                                    Some("NTP")
                                );
                                assert_eq!(
                                    d.get("timingPort").and_then(BplistValue::as_u64),
                                    Some(61410)
                                );
                                ntp_setup_uri = req.uri.clone();
                                // Receiver rejects Phase 1 `"NTP"` with 461!
                                format!(
                                    "RTSP/1.0 461 Unsupported Transport\r\nCSeq: {cseq}\r\nX-Apple-RequestReceivedTimestamp: {recv_ms}\r\nX-Apple-ProcessingTime: 1\r\nContent-Length: 0\r\n\r\n"
                                )
                                .into_bytes()
                            }
                            Some("SETUP") if cseq == 3 => {
                                assert_eq!(
                                    req.uri, ntp_setup_uri,
                                    "PTP fallback must use the exact same RTSP session URI"
                                );
                                let p1 = parse_bplist(&req.body).expect("phase 1 ptp bplist");
                                let d = p1.as_dict().expect("dict");
                                assert_eq!(
                                    d.get("timingProtocol").and_then(BplistValue::as_str),
                                    Some("PTP")
                                );
                                assert!(d.contains_key("timingPeerInfo"));
                                assert!(d.contains_key("timingPeerList"));
                                assert!(!d.contains_key("timingPort"));
                                let mut s1 = BTreeMap::new();
                                s1.insert("eventPort".to_string(), BplistValue::UInt(50001));
                                s1.insert(
                                    "timingPeerList".to_string(),
                                    BplistValue::Array(Vec::new()),
                                );
                                build_rtsp_bplist_200(cseq, &ts_hdrs, Some(&BplistValue::Dict(s1)))
                            }
                            Some("SETUP") if cseq == 4 => {
                                let parsed = parse_bplist(&req.body).expect("setup audio bplist");
                                if let Some(BplistValue::Data(k)) = parsed
                                    .as_dict()
                                    .and_then(|d| d.get("streams"))
                                    .and_then(BplistValue::as_array)
                                    .and_then(|a| a.first())
                                    .and_then(BplistValue::as_dict)
                                    .and_then(|s| s.get("shk"))
                                {
                                    captured_audio_key.copy_from_slice(&k[..32]);
                                }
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
                            Some("SETUP") if cseq == 5 => {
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
                        let enc = srv_ctrl.encrypt_bytes(&reply).expect("enc reply");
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
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::VideoTcp,
                        bytes,
                    } => {
                        assert!(bytes.len() >= VIDEO_HEADER_SIZE);
                        let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                            .expect("unpack probe video hdr");
                        assert_eq!(hdr.network_time >> 63, 0);
                        ptp_probe_hdrs.push(hdr);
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
        assert!(
            closed_timing_udp_on_fallback,
            "Phase 1 NTP->PTP fallback must close ChannelId::TimingUdp"
        );
        assert_eq!(ptp_probe_hdrs.len(), 2);
        assert_eq!(ptp_probe_hdrs[0].payload_type, PAYLOAD_TYPE_CODEC_DATA);
        assert_eq!(ptp_probe_hdrs[1].payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(
            ptp_probe_hdrs[0].network_time,
            ptp_probe_hdrs[1].network_time
        );
        assert_eq!(ptp_probe_hdrs[1].network_time >> 63, 0);

        let ptp_synth =
            build_synthetic_h264_test_frame(320, 192, 0, SyntheticPatternStyle::CompactGrayI16x16);
        session
            .send_codec_data_for_pts(now_ns, now_ns, &ptp_synth.avcc_record())
            .expect("ptp codec data");
        session
            .handle_input(
                now_ns,
                ProtocolInput::EnqueueVideoFrame {
                    payload: &ptp_synth.avcc_idr_au(),
                    is_keyframe: true,
                    pts_ns: now_ns,
                    width: 320,
                    height: 192,
                },
                &mut rng,
            )
            .expect("ptp paired idr");
        session
            .send_video_heartbeat(now_ns)
            .expect("ptp video heartbeat");
        let mut ptp_live_hdrs = Vec::new();
        while let Some(out) = session.poll_output() {
            if let ProtocolOutput::SendTcp {
                channel: ChannelId::VideoTcp,
                bytes,
            } = out
            {
                let h = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE]).expect("ptp h");
                assert_eq!(h.network_time >> 63, 0);
                ptp_live_hdrs.push(h);
            }
        }
        assert_eq!(ptp_live_hdrs.len(), 3);
        assert_eq!(ptp_live_hdrs[0].network_time, ptp_live_hdrs[1].network_time);
        assert_eq!(session.local_timing_port(), 0);
        assert_eq!(session.timing_mode(), Some(TimingMode::Ptp));
        assert!(!session.clock().is_sender_master());
        assert_eq!(session.clock().min_rtt_ns(), Some(2_000_000));

        let compact_alac = [0x20, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x07];
        let frame_dur_ns = session.audio_frame_duration_ns();
        let audio_start_ns = now_ns;
        let total_duration_ns: u64 = 16_200u64 * 1_000_000_000u64; // 4.5 FULL HOURS (16,200 s!)
        let end_ns = audio_start_ns + total_duration_ns + 50_000_000;

        let mut quantum_idx: u64 = 0;
        let mut accum_samples: u64 = 0;
        let mut audio_pkt_idx: u64 = 0;
        let mut midstream_0x90_resets: u64 = 0;
        let mut periodic_0x80_d7_count: u64 = 0;
        let mut feedback_replies: u64 = 0;
        let mut options_probes_seen: u64 = 0;
        let mut checked_60s_freq_lock = false;
        let mut checked_120s_freq_lock = false;
        let mut pending_ctrl_resp: Option<(TimestampNs, Vec<u8>)> = None;
        let mut min_capture_cushion_ns: i128 = i128::MAX;
        let mut max_capture_cushion_ns: i128 = i128::MIN;
        let mut min_arrival_margin_ns: i128 = i128::MAX;
        let mut max_arrival_margin_ns: i128 = i128::MIN;
        let mut locked_stream_lead_ns: Option<i128> = None;
        let mut max_locked_lead_drift_ns: i128 = 0;
        let mut last_wire_packet: Vec<u8> = Vec::new();

        loop {
            let next_quantum_ns = audio_start_ns
                + (((quantum_idx + 1) as u128 * 1024 * 1_000_000_000_000) / 47_999_040) as u64;
            if next_quantum_ns > end_ns {
                break;
            }

            if let Some(framer) = session.audio_framer.as_mut() {
                let skip_aead = (2_000..2_206_500).contains(&audio_pkt_idx);
                framer.set_fast_sim_skip_aead(skip_aead);
            }

            let next_proto_timeout = session.poll_timeout().unwrap_or(u64::MAX);
            let next_ctrl_rx = pending_ctrl_resp.as_ref().map_or(u64::MAX, |(rx, _)| *rx);
            let next_ev_ns = next_quantum_ns.min(next_proto_timeout).min(next_ctrl_rx);
            now_ns = next_ev_ns;

            if now_ns >= next_ctrl_rx {
                if let Some((rx_ns, enc_resp)) = pending_ctrl_resp.take() {
                    session
                        .handle_input(
                            rx_ns,
                            ProtocolInput::TcpBytes {
                                channel: ChannelId::ControlTcp,
                                data: &enc_resp,
                            },
                            &mut rng,
                        )
                        .expect("control response");
                }
            } else if now_ns >= next_proto_timeout {
                session
                    .handle_timeout(now_ns, &mut rng)
                    .expect("ptp fallback marathon timeout");
            } else {
                quantum_idx += 1;
                accum_samples += 1024;
                let n_pkts = (accum_samples / 352) as usize;
                accum_samples %= 352;
                for idx in 0..n_pkts {
                    let rem_after = (n_pkts - 1 - idx) as u64;
                    let frame_now_ns =
                        now_ns.saturating_sub(rem_after.saturating_mul(frame_dur_ns));
                    session
                        .handle_input(
                            frame_now_ns,
                            ProtocolInput::EnqueueAudioFrame {
                                payload: &compact_alac,
                                is_pcm_s16le: false,
                            },
                            &mut rng,
                        )
                        .expect("enqueue burst audio");
                    audio_pkt_idx += 1;

                    while let Some(out) = session.poll_output() {
                        match out {
                            ProtocolOutput::SendUdp {
                                channel: ChannelId::AudioControlUdp,
                                bytes,
                                ..
                            } => {
                                assert_eq!(bytes.len(), PTP_SYNC_PACKET_LEN);
                                let sync_pkt =
                                    unpack_ptp_time_announce(&bytes).expect("ptp announce");
                                if sync_pkt.is_first && audio_pkt_idx > 1 {
                                    midstream_0x90_resets += 1;
                                }
                                latest_sync = Some(sync_pkt);
                            }
                            ProtocolOutput::SendUdp {
                                channel: ChannelId::AudioDataUdp,
                                bytes,
                                ..
                            } => {
                                let hdr = RtpHeader::unpack(&bytes).expect("audio rtp header");
                                if audio_pkt_idx >= 2_208_500 {
                                    last_wire_packet = bytes;
                                }

                                let sync_pkt = latest_sync.expect("active sync packet");
                                let rtp_lead = (hdr.timestamp.wrapping_sub(sync_pkt.playhead_rtp)
                                    as i32) as i128;
                                let target_dac_atv_ns = (sync_pkt.ptp_nanos as i128)
                                    + (rtp_lead * 1_000_000_000) / 48_000;
                                let cap_cushion_ns =
                                    target_dac_atv_ns - (true_atv_ns(frame_now_ns) as i128);
                                let arrival_margin_ns =
                                    target_dac_atv_ns - (true_atv_ns(now_ns) as i128);
                                let exact_sample_ns = audio_start_ns
                                    + (((audio_pkt_idx - 1) as u128 * 352 * 1_000_000_000_000)
                                        / 47_999_040) as u64;
                                let stream_lead_ns =
                                    target_dac_atv_ns - (true_atv_ns(exact_sample_ns) as i128);

                                if now_ns.saturating_sub(audio_start_ns) >= 120_000_000_000 {
                                    let locked_base =
                                        *locked_stream_lead_ns.get_or_insert(stream_lead_ns);
                                    let locked_drift = (stream_lead_ns - locked_base).abs();
                                    max_locked_lead_drift_ns =
                                        max_locked_lead_drift_ns.max(locked_drift);
                                    assert!(
                                        locked_drift <= 2_500_000,
                                        "post-lock DAC stream lead drifted > 2.5 ms at pkt={audio_pkt_idx}: {:.3} ms",
                                        locked_drift as f64 / 1e6
                                    );
                                }
                                min_capture_cushion_ns = min_capture_cushion_ns.min(cap_cushion_ns);
                                max_capture_cushion_ns = max_capture_cushion_ns.max(cap_cushion_ns);
                                min_arrival_margin_ns =
                                    min_arrival_margin_ns.min(arrival_margin_ns);
                                max_arrival_margin_ns =
                                    max_arrival_margin_ns.max(arrival_margin_ns);
                                assert!(
                                    (91_000_000..=110_000_000).contains(&cap_cushion_ns),
                                    "PTP fallback frame-enqueue cushion drifted at pkt={audio_pkt_idx}: {:.3} ms",
                                    cap_cushion_ns as f64 / 1e6
                                );
                                assert!(
                                    (71_000_000..=110_000_000).contains(&arrival_margin_ns),
                                    "PTP fallback burst arrival margin underran/overran at pkt={audio_pkt_idx}: {:.3} ms",
                                    arrival_margin_ns as f64 / 1e6
                                );
                            }
                            _ => {}
                        }
                    }
                }
                continue;
            }

            while let Some(out) = session.poll_output() {
                match out {
                    ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        bytes,
                        ..
                    } => {
                        assert_eq!(bytes.len(), PTP_SYNC_PACKET_LEN);
                        let sync_pkt = unpack_ptp_time_announce(&bytes).expect("ptp 0xD7");
                        assert!(!sync_pkt.is_first, "zero mid-stream 0x90 resets allowed");
                        periodic_0x80_d7_count += 1;
                        latest_sync = Some(sync_pkt);
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        assert!(
                            pending_ctrl_resp.is_none(),
                            "POST /feedback and in-session OPTIONS * must remain staggered"
                        );
                        let plain = hap_decrypt_all(&mut srv_ctrl, &bytes);
                        let req = decode_single_http(&plain);
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        match req.method.as_deref() {
                            Some("POST") => {
                                feedback_replies += 1;
                                // Exact tvOS 27.2.1 behavior: POST /feedback omits X-Apple-RequestReceivedTimestamp!
                                let resp_plain = build_rtsp_bplist_200(cseq, &[], None);
                                let enc_resp = srv_ctrl.encrypt_bytes(&resp_plain).expect("enc fb");
                                pending_ctrl_resp = Some((now_ns + 2_500_000, enc_resp));
                            }
                            Some("OPTIONS") => {
                                options_probes_seen += 1;
                                let up_ns = 1_000_000 + ((options_probes_seen * 179_424) % 700_000);
                                let down_ns = if options_probes_seen.is_multiple_of(30) {
                                    75_000_000
                                } else {
                                    1_000_000 + ((options_probes_seen * 271_828) % 700_000)
                                };
                                let recv_ms = (true_atv_ns(now_ns + up_ns) / 1_000_000).to_string();
                                let resp_plain = build_rtsp_bplist_200(
                                    cseq,
                                    &[
                                        ("X-Apple-RequestReceivedTimestamp", recv_ms.as_str()),
                                        ("X-Apple-ProcessingTime", "1"),
                                    ],
                                    None,
                                );
                                let enc_resp =
                                    srv_ctrl.encrypt_bytes(&resp_plain).expect("enc opt");
                                pending_ctrl_resp =
                                    Some((now_ns + up_ns + 1_000_000 + down_ns, enc_resp));
                            }
                            other => panic!("unexpected in-session RTSP method: {other:?}"),
                        }
                    }
                    _ => {}
                }
            }

            if !checked_60s_freq_lock && now_ns.saturating_sub(audio_start_ns) >= 60_000_000_000 {
                checked_60s_freq_lock = true;
                let i_60s = session.clock().estimated_rate_ppb();
                assert!(
                    (54_000..=68_000).contains(&i_60s),
                    "in-session OPTIONS * integrator freq_ppb must lock +64 ppm within <= 10 ppm in < 60 s, got {i_60s} ppb"
                );
            }
            if !checked_120s_freq_lock && now_ns.saturating_sub(audio_start_ns) >= 120_000_000_000 {
                checked_120s_freq_lock = true;
                let i_120s = session.clock().estimated_rate_ppb();
                assert!(
                    (i_120s - 64_000).abs() <= 6_000,
                    "in-session OPTIONS * freq_ppb must lock +64 ppm by 120 s, got {i_120s} ppb"
                );
            }
        }

        let final_freq_ppb = session.clock().estimated_rate_ppb();
        assert!(
            (final_freq_ppb - 64_000).abs() <= 3_500,
            "4.5-hour learned crystal skew must stay locked at +64 ppm, got {final_freq_ppb} ppb"
        );
        let (_, dec_tail) =
            decrypt_audio_packet(&last_wire_packet, &captured_audio_key).expect("decrypt tail pkt");
        assert!(dec_tail.ends_with(&compact_alac));
        assert_eq!(midstream_0x90_resets, 0);
        assert!(audio_pkt_idx > 2_208_000);
        assert!(periodic_0x80_d7_count >= 16_200);
        assert!(feedback_replies >= 8_100);
        assert!(
            options_probes_seen >= 4_040,
            "options_probes_seen={options_probes_seen}"
        );
        assert!(checked_60s_freq_lock);
        assert!(checked_120s_freq_lock);
        assert!(max_locked_lead_drift_ns <= 2_500_000);
        assert!(min_capture_cushion_ns >= 91_000_000 && max_capture_cushion_ns <= 110_000_000);
        assert!(min_arrival_margin_ns >= 71_000_000 && max_arrival_margin_ns <= 110_000_000);

        // ====================================================================
        // Part B: Phase 1 `"NTP"` rejected with `400 Bad Request` -> `"PTP"` fallback,
        // AND non-`200` (`405 Method Not Allowed`) on an in-session `OPTIONS *` probe
        // disables further `OPTIONS *` probes gracefully without killing the session
        // (while non-`200` on `POST /feedback` still fails cleanly).
        // ====================================================================
        let mut cfg_b = AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred));
        cfg_b.timing_protocol = TimingProtocolPreference::NtpWithPtpFallback;
        cfg_b.preferred_video_cipher = Some(MirrorCipherMode::HapDataStreamChaCha);
        let mut session_b = AirPlay2Session::new(cfg_b);
        let _ = session_b.poll_output();
        let mut t_b: TimestampNs = 2_000_000_000;
        session_b
            .handle_input(
                t_b,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 70]),
                },
                &mut rng,
            )
            .expect("connect B");
        let Some(ProtocolOutput::SendTcp { bytes: b_v1, .. }) = session_b.poll_output() else {
            panic!("expected B V1");
        };
        let mut b_http = HttpByteDecoder::new();
        b_http.feed(&b_v1);
        let b_v1_msg = b_http.next_message().expect("b v1").expect("b v1 msg");
        let b_v1_tlv = decode_tlv8(&b_v1_msg.body).expect("b v1 tlv");
        let b_cli_pub: [u8; 32] = b_v1_tlv
            .get(&TLV_PUBLIC_KEY)
            .expect("pk")
            .as_slice()
            .try_into()
            .expect("32B");
        let b_shared = srv_eph_sk
            .diffie_hellman(&PublicKey::from(b_cli_pub))
            .to_bytes();
        let b_vkey = hkdf_sha512_32(
            &b_shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("b vkey");
        let mut b_sig_msg = Vec::new();
        b_sig_msg.extend_from_slice(&srv_eph_pub);
        b_sig_msg.extend_from_slice(b"02:AA:BB:CC:DD:01");
        b_sig_msg.extend_from_slice(&b_cli_pub);
        let b_sig = server_sk.sign(&b_sig_msg).to_bytes();
        let b_v2_plain = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:01".to_vec()),
            TlvItem::new(TLV_SIGNATURE, b_sig.to_vec()),
        ]);
        let b_v2_enc = ChaCha20Poly1305::new(Key::from_slice(&b_vkey))
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                b_v2_plain.as_slice(),
            )
            .expect("enc b v2");
        let b_v2_body = encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_PUBLIC_KEY, srv_eph_pub.to_vec()),
            TlvItem::new(TLV_ENCRYPTED_DATA, b_v2_enc),
        ]);
        let mut b_v2_http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            b_v2_body.len()
        )
        .into_bytes();
        b_v2_http.extend_from_slice(&b_v2_body);
        session_b
            .handle_input(
                t_b,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &b_v2_http,
                },
                &mut rng,
            )
            .expect("b v2");
        let _ = session_b.poll_output();
        session_b
            .handle_input(
                t_b,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &v4_http,
                },
                &mut rng,
            )
            .expect("b v4");

        let (bc2s, bs2c) = derive_hap_control_keys(&b_shared).expect("b ctrl keys");
        let mut b_srv_ctrl = HapCodec::new(&bs2c, &bc2s);
        let mut b_ready = false;
        for _ in 0..64 {
            while let Some(out) = session_b.poll_output() {
                match out {
                    ProtocolOutput::ConnectTcp { channel, .. } => {
                        session_b
                            .handle_input(
                                t_b,
                                ProtocolInput::TcpConnected {
                                    channel,
                                    local_ip: Some([192, 0, 2, 70]),
                                },
                                &mut rng,
                            )
                            .expect("b tcp");
                    }
                    ProtocolOutput::BindUdp { channel } => {
                        session_b
                            .handle_input(
                                t_b,
                                ProtocolInput::UdpBound {
                                    channel,
                                    local_port: 61500,
                                },
                                &mut rng,
                            )
                            .expect("b udp");
                    }
                    ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes,
                    } => {
                        let req = decode_single_http(&hap_decrypt_all(&mut b_srv_ctrl, &bytes));
                        let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                        t_b += 2_000_000;
                        let reply = match (req.method.as_deref(), cseq) {
                            (Some("SETUP"), 2) => {
                                format!(
                                    "RTSP/1.0 400 Bad Request\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n"
                                )
                                .into_bytes()
                            }
                            (Some("SETUP"), 3) => build_rtsp_bplist_200(
                                cseq,
                                &[],
                                Some(&BplistValue::Dict(BTreeMap::from([(
                                    "eventPort".to_string(),
                                    BplistValue::UInt(50001),
                                )]))),
                            ),
                            (Some("SETUP"), 4) => build_rtsp_bplist_200(
                                cseq,
                                &[],
                                Some(&BplistValue::Dict(BTreeMap::from([(
                                    "streams".to_string(),
                                    BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                                        ("type".to_string(), BplistValue::UInt(96)),
                                        ("dataPort".to_string(), BplistValue::UInt(57002)),
                                        ("controlPort".to_string(), BplistValue::UInt(53466)),
                                    ]))]),
                                )]))),
                            ),
                            (Some("SETUP"), 5) => build_rtsp_bplist_200(
                                cseq,
                                &[],
                                Some(&BplistValue::Dict(BTreeMap::from([(
                                    "streams".to_string(),
                                    BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                                        ("type".to_string(), BplistValue::UInt(110)),
                                        ("dataPort".to_string(), BplistValue::UInt(50015)),
                                    ]))]),
                                )]))),
                            ),
                            _ => build_rtsp_bplist_200(cseq, &[], None),
                        };
                        let enc = b_srv_ctrl.encrypt_bytes(&reply).expect("enc");
                        session_b
                            .handle_input(
                                t_b,
                                ProtocolInput::TcpBytes {
                                    channel: ChannelId::ControlTcp,
                                    data: &enc,
                                },
                                &mut rng,
                            )
                            .expect("b resp");
                    }
                    ProtocolOutput::Event(SessionEvent::StreamingReady { .. }) => {
                        b_ready = true;
                    }
                    _ => {}
                }
            }
            if b_ready {
                break;
            }
            t_b += 150_000_000;
            session_b.handle_timeout(t_b, &mut rng).expect("b timeout");
        }
        assert!(b_ready);
        assert_eq!(session_b.timing_mode(), Some(TimingMode::Ptp));

        // Drive 20 seconds of streaming where OPTIONS * returns 405 Method Not Allowed
        let mut saw_405_options = false;
        for _ in 0..40 {
            t_b += 500_000_000;
            session_b
                .handle_timeout(t_b, &mut rng)
                .expect("streaming step must stay alive");
            while let Some(out) = session_b.poll_output() {
                if let ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } = out
                {
                    let req = decode_single_http(&hap_decrypt_all(&mut b_srv_ctrl, &bytes));
                    let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                    let resp_plain = if req.method.as_deref() == Some("OPTIONS") {
                        saw_405_options = true;
                        format!(
                            "RTSP/1.0 405 Method Not Allowed\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n"
                        )
                        .into_bytes()
                    } else {
                        build_rtsp_bplist_200(cseq, &[], None)
                    };
                    let enc = b_srv_ctrl.encrypt_bytes(&resp_plain).expect("enc");
                    session_b
                        .handle_input(
                            t_b + 1_000_000,
                            ProtocolInput::TcpBytes {
                                channel: ChannelId::ControlTcp,
                                data: &enc,
                            },
                            &mut rng,
                        )
                        .expect("non-200 on OPTIONS * MUST NOT fail session!");
                }
            }
        }
        assert!(saw_405_options);
        assert!(session_b.is_streaming_ready());
        assert!(!session_b.is_closed());
        assert!(!session_b.rtsp().expect("rtsp").in_session_options_enabled());
        assert_eq!(session_b.rtsp().expect("rtsp").options_probe_count(), 1);

        // Verify a genuine non-200 (`503`) on `POST /feedback` STILL returns `CoreError::RtspStatus`!
        let mut got_fb_err = false;
        for _ in 0..6 {
            t_b += 500_000_000;
            session_b.handle_timeout(t_b, &mut rng).expect("timeout");
            while let Some(out) = session_b.poll_output() {
                if let ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } = out
                {
                    let req = decode_single_http(&hap_decrypt_all(&mut b_srv_ctrl, &bytes));
                    assert_eq!(req.method.as_deref(), Some("POST"));
                    let cseq: u32 = req.header("cseq").expect("cseq").parse().expect("u32");
                    let err_plain = format!(
                        "RTSP/1.0 503 Service Unavailable\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n"
                    )
                    .into_bytes();
                    let enc = b_srv_ctrl.encrypt_bytes(&err_plain).expect("enc 503");
                    let res = session_b.handle_input(
                        t_b + 1_000_000,
                        ProtocolInput::TcpBytes {
                            channel: ChannelId::ControlTcp,
                            data: &enc,
                        },
                        &mut rng,
                    );
                    assert!(matches!(
                        res,
                        Err(CoreError::RtspStatus { status: 503, .. })
                    ));
                    got_fb_err = true;
                }
            }
            if got_fb_err {
                break;
            }
        }
        assert!(got_fb_err);
    }

    #[test]
    fn test_pair_only_persistent_m1_m6_emits_paired_and_closes_without_verify_or_rtsp() {
        let mut rng = DeterministicRng::new(0xA1B2_C3D4);
        let pin = "4821";
        let salt = [0x61u8; 16];
        let atv_id = "02:AA:BB:CC:DD:21";
        let atv_ed = SigningKey::from_bytes(&[0x53u8; 32]);
        let atv_pub = atv_ed.verifying_key().to_bytes();

        let device = DiscoveredDevice {
            id: atv_id.to_string(),
            name: "Pair-Only Receiver".to_string(),
            host_name: "Pair-Only-Receiver.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 61)),
            port: 7000,
            model: "AppleTV14,1".to_string(),
            features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: Some(encode_hex(&atv_pub)),
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut cfg = AirPlay2SessionConfig::new(device, AirPlay2Auth::InteractiveOnScreenPin);
        assert!(!cfg.pair_only, "pair_only must default to false");
        cfg.pair_only = true;
        cfg.paired_at_unix = 1_760_200_123;
        let mut session = AirPlay2Session::new(cfg);

        assert_eq!(
            drain_all_outputs(&mut session),
            vec![ProtocolOutput::ConnectTcp {
                channel: ChannelId::ControlTcp,
                port: 7000,
            }]
        );

        let mut now_ns: TimestampNs = 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("control connected");

        // POST /pair-pin-start -> 200 OK -> PinRequired
        let tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        assert_eq!(
            decode_single_http(&tx).uri.as_deref(),
            Some("/pair-pin-start")
        );
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &build_http_tlv_ok_bytes(&[]),
                },
                &mut rng,
            )
            .expect("pin-start ok");
        assert_eq!(
            drain_all_outputs(&mut session),
            vec![ProtocolOutput::Event(SessionEvent::PinRequired)]
        );

        // Supply PIN -> SRP M1..M6
        now_ns += 1_000_000;
        session
            .handle_input(now_ns, ProtocolInput::UserPin(pin.to_string()), &mut rng)
            .expect("supply pin");

        let (v, b, pad_b) = test_srp_server_b(pin, &salt, &[0x49u8; 32]);

        // M1 -> M2
        let m1_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let m1_tlv = decode_tlv8(&decode_single_http(&m1_tx).body).expect("m1 tlv");
        assert_eq!(m1_tlv.get(&TLV_STATE).map(Vec::as_slice), Some(&[1u8][..]));
        let m2_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, pad_b.to_vec()),
        ]));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &m2_http,
                },
                &mut rng,
            )
            .expect("m2");

        // M3 -> M4
        let m3_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let m3_tlv = decode_tlv8(&decode_single_http(&m3_tx).body).expect("m3 tlv");
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("pad_a");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("client_m1");
        let srv_k = test_srp_server_k(v, &b, pad_a, &pad_b);
        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(client_m1);
        hm2.update(srv_k);
        let m4_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::new(TLV_PROOF, hm2.finalize().to_vec()),
        ]));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &m4_http,
                },
                &mut rng,
            )
            .expect("m4");

        // M5 -> M6
        let m5_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let m5_tlv = decode_tlv8(&decode_single_http(&m5_tx).body).expect("m5 tlv");
        let enc_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )
        .expect("m5 enc key");
        let acc_sign_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )
        .expect("acc sign key");
        let ps_aead = ChaCha20Poly1305::new(Key::from_slice(&enc_key));
        let _ = ps_aead
            .decrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg05"),
                Payload {
                    msg: m5_tlv.get(&TLV_ENCRYPTED_DATA).expect("m5 enc"),
                    aad: &[],
                },
            )
            .expect("decrypt m5");

        let mut acc_msg = Vec::new();
        acc_msg.extend_from_slice(&acc_sign_key);
        acc_msg.extend_from_slice(atv_id.as_bytes());
        acc_msg.extend_from_slice(&atv_pub);
        let acc_sig = atv_ed.sign(&acc_msg);
        let m6_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, atv_pub.to_vec()),
            TlvItem::new(TLV_SIGNATURE, acc_sig.to_bytes().to_vec()),
        ]);
        let m6_enc = ps_aead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg06"),
                Payload {
                    msg: &m6_sub,
                    aad: &[],
                },
            )
            .expect("encrypt m6");
        let m6_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 6),
            TlvItem::new(TLV_ENCRYPTED_DATA, m6_enc),
        ]));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &m6_http,
                },
                &mut rng,
            )
            .expect("m6");

        let m6_outs = drain_all_outputs(&mut session);
        assert_eq!(
            m6_outs.len(),
            3,
            "pair_only M1-M6 must emit only [Paired, CloseChannel, Torndown]: {m6_outs:?}"
        );
        match &m6_outs[0] {
            ProtocolOutput::Event(SessionEvent::Paired(cred)) => {
                assert_eq!(cred.device_id, atv_id);
                assert_eq!(cred.device_ltpk_hex, encode_hex(&atv_pub));
                assert_eq!(cred.paired_at_unix, 1_760_200_123);
            }
            other => panic!("expected SessionEvent::Paired first, got {other:?}"),
        }
        assert_eq!(
            m6_outs[1],
            ProtocolOutput::CloseChannel {
                channel: ChannelId::ControlTcp,
            }
        );
        assert_eq!(m6_outs[2], ProtocolOutput::Event(SessionEvent::Torndown));
        assert!(session.is_closed());
        assert!(!session.is_streaming_ready());
        assert!(session.rtsp().is_none());
        assert!(session.poll_timeout().is_none());
    }

    #[test]
    fn test_pair_only_transient_m1_m4_closes_cleanly_without_rtsp() {
        use crate::airplay2::srp::TRANSIENT_PAIRING_PIN;

        let mut rng = DeterministicRng::new(0xD4E5_F607);
        let salt = [0x72u8; 16];
        let device = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:22".to_string(),
            name: "Transient Pair-Only Receiver".to_string(),
            host_name: "Transient-Receiver.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62)),
            port: 7000,
            model: "AppleTV14,1".to_string(),
            features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::DirectIpGetInfo,
        };

        let mut cfg = AirPlay2SessionConfig::new(device, AirPlay2Auth::TransientPin3939);
        cfg.pair_only = true;
        let mut session = AirPlay2Session::new(cfg);

        assert_eq!(
            drain_all_outputs(&mut session),
            vec![ProtocolOutput::ConnectTcp {
                channel: ChannelId::ControlTcp,
                port: 7000,
            }]
        );

        let mut now_ns: TimestampNs = 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("control connected");

        let (v, b, pad_b) = test_srp_server_b(TRANSIENT_PAIRING_PIN, &salt, &[0x5Bu8; 32]);

        // M1 -> M2
        let m1_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let m1_http = decode_single_http(&m1_tx);
        assert_eq!(m1_http.uri.as_deref(), Some("/pair-setup"));
        let m1_tlv = decode_tlv8(&m1_http.body).expect("m1 tlv");
        assert_eq!(m1_tlv.get(&TLV_STATE).map(Vec::as_slice), Some(&[1u8][..]));
        let m2_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, pad_b.to_vec()),
        ]));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &m2_http,
                },
                &mut rng,
            )
            .expect("m2");

        // M3 -> M4
        let m3_tx = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
        let m3_tlv = decode_tlv8(&decode_single_http(&m3_tx).body).expect("m3 tlv");
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("pad_a");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("client_m1");
        let srv_k = test_srp_server_k(v, &b, pad_a, &pad_b);
        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(client_m1);
        hm2.update(srv_k);
        let m4_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::new(TLV_PROOF, hm2.finalize().to_vec()),
        ]));
        now_ns += 1_000_000;
        session
            .handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &m4_http,
                },
                &mut rng,
            )
            .expect("m4");

        let m4_outs = drain_all_outputs(&mut session);
        assert_eq!(
            m4_outs,
            vec![
                ProtocolOutput::CloseChannel {
                    channel: ChannelId::ControlTcp,
                },
                ProtocolOutput::Event(SessionEvent::Torndown),
            ],
            "pair_only transient M1-M4 must close ControlTcp without starting RTSP"
        );
        assert!(session.is_closed());
        assert!(!session.is_streaming_ready());
        assert!(session.rtsp().is_none());
        assert!(session.poll_timeout().is_none());
    }

    #[test]
    fn test_handshake_timeouts_and_fallback_predicates() {
        assert_eq!(
            HandshakeTimeouts::DEFAULT,
            HandshakeTimeouts {
                ntp_stall_fallback: Duration::from_millis(3500),
                outer_connecting: Duration::from_secs(15),
                fallback_teardown: Duration::from_millis(200),
                cancel_teardown: Duration::from_millis(250),
            }
        );
        assert_eq!(HandshakeTimeouts::default(), HandshakeTimeouts::DEFAULT);

        assert!(is_handshake_timeout_error(&CoreError::Network(
            "TCP connect timed out".to_string()
        )));
        assert!(is_handshake_timeout_error(&CoreError::RtspStatus {
            status: 408,
            message: "Request Timeout".to_string(),
        }));
        assert!(!is_handshake_timeout_error(&CoreError::PairingFailed(
            "pairing timed out".to_string()
        )));
        assert!(!is_handshake_timeout_error(&CoreError::Crypto(
            "timeout".to_string()
        )));
        assert!(!is_handshake_timeout_error(&CoreError::InvalidArgument(
            "timeout".to_string()
        )));

        assert!(can_fallback_to_ptp(
            TimingProtocolPreference::NtpWithPtpFallback,
            true,
            false,
            0,
            false
        ));
        assert!(!can_fallback_to_ptp(
            TimingProtocolPreference::NtpWithPtpFallback,
            true,
            true,
            0,
            false
        ));
        assert!(!can_fallback_to_ptp(
            TimingProtocolPreference::NtpWithPtpFallback,
            true,
            false,
            1,
            false
        ));
        assert!(!can_fallback_to_ptp(
            TimingProtocolPreference::PtpOnly,
            true,
            false,
            0,
            false
        ));
        assert!(!can_fallback_to_ptp(
            TimingProtocolPreference::NtpWithPtpFallback,
            false,
            false,
            0,
            false
        ));
        assert!(!can_fallback_to_ptp(
            TimingProtocolPreference::NtpWithPtpFallback,
            true,
            false,
            0,
            true
        ));
    }

    #[test]
    fn test_session_pre_phase2_fallback_to_ntp_records_ntp_fallback_timing_mode() {
        use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
        use crate::airplay2::http::HttpByteDecoder;
        use crate::airplay2::tlv8::{
            decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
            TLV_SIGNATURE, TLV_STATE,
        };
        use crate::bplist::BplistValue;
        use crate::discovery::{
            AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource,
        };

        for reason in [
            TimingFallbackReason::LocalPtpSyncFailed,
            TimingFallbackReason::ReceiverRejectedPtpSetup { status: 461 },
        ] {
            let mut rng = DeterministicRng::new(0x0044_5566_7788_99AA);
            let client_sk = SigningKey::from_bytes(&[0x51u8; 32]);
            let server_sk = SigningKey::from_bytes(&[0x61u8; 32]);
            let dev = DiscoveredDevice {
                id: "02:AA:BB:CC:DD:44".to_string(),
                name: "Pre-Phase2 Fallback TV".to_string(),
                host_name: "Pre-Phase2-TV.local".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
                port: 7000,
                model: "AppleTV11,1".to_string(),
                features: AirPlayFeatures(AirPlayFeatures::SUPPORTS_PTP),
                status_flags: AirPlayStatusFlags::default(),
                public_key_hex: None,
                pairing_id: None,
                source_version: Some("1005.13.2".to_string()),
                max_display_mode: Some((1920, 1080, 60)),
                keep_alive_send_stats_as_body: false,
                realtime_audio_formats: 0,
                discovery_source: DiscoverySource::DirectIpGetInfo,
            };
            let cred = DeviceCredential {
                device_id: dev.id.clone(),
                device_name: dev.name.clone(),
                client_uuid: "throwbeam-pre-phase2-fallback".to_string(),
                client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
                client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
                device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
                paired_at_unix: 1_700_000_000,
            };

            // Default NtpWithPtpFallback: verify maybe_start_audio_and_clock transitions to
            // TimingMode::NtpFallback when fallback_to_ntp runs before Phase 2.
            let cfg =
                AirPlay2SessionConfig::new_audio_only(dev, AirPlay2Auth::PairedCredential(cred));
            assert_eq!(
                cfg.timing_protocol,
                TimingProtocolPreference::NtpWithPtpFallback
            );
            let mut session = AirPlay2Session::new(cfg);
            let _ = drain_all_outputs(&mut session);

            let mut now_ns: TimestampNs = 1_000_000;
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpConnected {
                        channel: ChannelId::ControlTcp,
                        local_ip: Some([192, 0, 2, 10]),
                    },
                    &mut rng,
                )
                .expect("ctrl connected");

            // Pair-Verify V1 -> V2 -> V3 -> V4
            let v1_wire = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
            let mut http_srv = HttpByteDecoder::new();
            http_srv.feed(&v1_wire);
            let v1_msg = http_srv.next_message().expect("v1").expect("v1 msg");
            let v1_tlv = decode_tlv8(&v1_msg.body).expect("v1 tlv");
            let client_eph_pub: [u8; 32] = v1_tlv
                .get(&TLV_PUBLIC_KEY)
                .expect("v1 pk")
                .as_slice()
                .try_into()
                .expect("32B");

            let srv_eph_sk = StaticSecret::from([0x82u8; 32]);
            let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
            let shared = srv_eph_sk
                .diffie_hellman(&PublicKey::from(client_eph_pub))
                .to_bytes();
            let verify_key = hkdf_sha512_32(
                &shared,
                b"Pair-Verify-Encrypt-Salt",
                b"Pair-Verify-Encrypt-Info",
            )
            .expect("verify key");
            let mut srv_sig_msg = Vec::new();
            srv_sig_msg.extend_from_slice(&srv_eph_pub);
            srv_sig_msg.extend_from_slice(b"02:AA:BB:CC:DD:44");
            srv_sig_msg.extend_from_slice(&client_eph_pub);
            let srv_sig = server_sk.sign(&srv_sig_msg).to_bytes();
            let v2_plain = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:44".to_vec()),
                TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
            ]);
            let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&verify_key))
                .encrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                    v2_plain.as_slice(),
                )
                .expect("enc v2");
            let v2_wire = build_http_tlv_ok_bytes(&encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 2),
                TlvItem::new(TLV_PUBLIC_KEY, srv_eph_pub.to_vec()),
                TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
            ]));
            now_ns += 1_000_000;
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &v2_wire,
                    },
                    &mut rng,
                )
                .expect("v2");
            let _ = drain_all_outputs(&mut session); // V3

            let v4_wire = build_http_tlv_ok_bytes(&encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]));
            now_ns += 1_000_000;
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &v4_wire,
                    },
                    &mut rng,
                )
                .expect("v4");

            // Invoke fallback_to_ntp BEFORE Phase 2 Audio SETUP completes!
            now_ns += 1_000_000;
            assert!(session.fallback_to_ntp(now_ns, reason));

            let (c2s, s2c) = derive_hap_control_keys(&shared).expect("hap keys");
            let mut srv_hap = HapCodec::new(&s2c, &c2s);
            let mut ctrl_http = HttpByteDecoder::new();

            fn drive_next_rtsp(
                session: &mut AirPlay2Session,
                now_ns: &mut TimestampNs,
                srv_hap: &mut HapCodec,
                ctrl_http: &mut HttpByteDecoder,
                rng: &mut dyn RngSource,
            ) -> (String, u32) {
                for _ in 0..8 {
                    let outs = drain_all_outputs(session);
                    for out in outs {
                        match out {
                            ProtocolOutput::BindUdp { channel } => {
                                *now_ns += 100_000;
                                session
                                    .handle_input(
                                        *now_ns,
                                        ProtocolInput::UdpBound {
                                            channel,
                                            local_port: 54_321,
                                        },
                                        rng,
                                    )
                                    .expect("udp bound");
                            }
                            ProtocolOutput::SendTcp {
                                channel: ChannelId::ControlTcp,
                                bytes,
                            } => {
                                srv_hap.feed_ciphertext(&bytes);
                                while let Some(p) = srv_hap.poll_plaintext().expect("dec") {
                                    ctrl_http.feed(&p);
                                }
                                if let Some(msg) = ctrl_http.next_message().expect("http") {
                                    let cseq: u32 =
                                        msg.header("cseq").expect("cseq").parse().expect("u32");
                                    let method = msg.method.expect("method");
                                    return (method, cseq);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                panic!("expected next ControlTcp RTSP request");
            }

            // OPTIONS * -> 200 OK
            let (m_opt, c_opt) = drive_next_rtsp(
                &mut session,
                &mut now_ns,
                &mut srv_hap,
                &mut ctrl_http,
                &mut rng,
            );
            assert_eq!(m_opt, "OPTIONS");
            now_ns += 1_000_000;
            let opt_enc = srv_hap
                .encrypt_bytes(
                    format!("RTSP/1.0 200 OK\r\nCSeq: {c_opt}\r\nContent-Length: 0\r\n\r\n")
                        .as_bytes(),
                )
                .expect("enc opt");
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &opt_enc,
                    },
                    &mut rng,
                )
                .expect("opt ok");

            // Phase 1 Control SETUP -> 200 OK
            let (m_p1, c_p1) = drive_next_rtsp(
                &mut session,
                &mut now_ns,
                &mut srv_hap,
                &mut ctrl_http,
                &mut rng,
            );
            assert_eq!(m_p1, "SETUP");
            let p1_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([
                ("timingPort".to_string(), BplistValue::UInt(53_500)),
                ("skipRecord".to_string(), BplistValue::Bool(true)),
            ])));
            let mut p1_raw = format!(
                "RTSP/1.0 200 OK\r\nCSeq: {c_p1}\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                p1_body.len()
            )
            .into_bytes();
            p1_raw.extend_from_slice(&p1_body);
            now_ns += 1_000_000;
            let p1_enc = srv_hap.encrypt_bytes(&p1_raw).expect("enc p1");
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &p1_enc,
                    },
                    &mut rng,
                )
                .expect("p1 ok");

            // Phase 2 Audio SETUP -> 200 OK -> triggers maybe_start_audio_and_clock!
            let (m_p2, c_p2) = drive_next_rtsp(
                &mut session,
                &mut now_ns,
                &mut srv_hap,
                &mut ctrl_http,
                &mut rng,
            );
            assert_eq!(m_p2, "SETUP");
            let p2_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
                "streams".to_string(),
                BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                    ("type".to_string(), BplistValue::UInt(96)),
                    ("dataPort".to_string(), BplistValue::UInt(57_000)),
                    ("controlPort".to_string(), BplistValue::UInt(57_001)),
                ]))]),
            )])));
            let mut p2_raw = format!(
                "RTSP/1.0 200 OK\r\nCSeq: {c_p2}\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                p2_body.len()
            )
            .into_bytes();
            p2_raw.extend_from_slice(&p2_body);
            now_ns += 1_000_000;
            let p2_enc = srv_hap.encrypt_bytes(&p2_raw).expect("enc p2");
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &p2_enc,
                    },
                    &mut rng,
                )
                .expect("p2 ok");

            assert_eq!(
                session.timing_mode(),
                Some(TimingMode::NtpFallback),
                "pre-Phase-2 fallback ({reason:?}) must record TimingMode::NtpFallback"
            );
            assert_eq!(session.timing_fallback_reason(), Some(reason));
            assert_eq!(session.active_timing_protocol(), Some(TimingProtocol::Ntp));
        }
    }

    #[test]
    fn test_recommended_auth_never_downgrades_stored_cred_pair_verify_timeout_and_auth_debug() {
        // Device advertising zero status flags (e.g., spoofed mDNS omitting PIN_REQUIRED)
        let device = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:88".to_string(),
            name: "Spoofed Flags TV".to_string(),
            host_name: "Spoofed.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88)),
            port: 7000,
            model: "AppleTV14,1".to_string(),
            features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: None,
            pairing_id: None,
            source_version: None,
            max_display_mode: None,
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::MdnsMulticast,
        };
        let cred = DeviceCredential {
            device_id: device.id.clone(),
            device_name: device.name.clone(),
            client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            client_ltsk_hex: "aa".repeat(32),
            client_ltpk_hex: "bb".repeat(32),
            device_ltpk_hex: "cc".repeat(32),
            paired_at_unix: 1_760_000_000,
        };

        // 1. With stored credential, recommended_auth_strategy MUST select PairedCredential and
        //    NEVER downgrade to TransientPin3939.
        let auth_with_cred = recommended_auth_strategy(&device, Some(cred.clone()));
        assert!(matches!(auth_with_cred, AirPlay2Auth::PairedCredential(_)));
        assert!(!auth_with_cred.is_unauthenticated_transient());

        // Without stored credential and no PIN flag, TransientPin3939 is marked unauthenticated.
        let auth_no_cred = recommended_auth_strategy(&device, None);
        assert!(matches!(auth_no_cred, AirPlay2Auth::TransientPin3939));
        assert!(auth_no_cred.is_unauthenticated_transient());

        // 2. Redacted Debug on AirPlay2Auth::ExplicitPin & PairedCredential.
        let pin_dbg = format!("{:?}", AirPlay2Auth::ExplicitPin("4242".to_string()));
        assert!(pin_dbg.contains("[REDACTED]") && !pin_dbg.contains("4242"));
        let paired_dbg = format!("{auth_with_cred:?}");
        assert!(paired_dbg.contains("[REDACTED]") && !paired_dbg.contains(&"aa".repeat(32)));

        // 3. AirPlay2Session exposes an internal PairVerify deadline via poll_timeout() with a
        //    10 s floor (and honors larger custom rtsp_step_timeout_ns values), erroring when
        //    handle_timeout() fires.
        let mut rng = DeterministicRng::new(0x9988_7766);
        let mut session = AirPlay2Session::new(AirPlay2SessionConfig::new(
            device.clone(),
            AirPlay2Auth::PairedCredential(cred.clone()),
        ));
        let _ = drain_all_outputs(&mut session);
        session
            .handle_input(
                1_000_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("start pair-verify");
        let pv_deadline = session
            .poll_timeout()
            .expect("PairVerify phase must expose an internal poll_timeout deadline");
        assert_eq!(
            pv_deadline,
            1_000_000_000 + 10_000_000_000,
            "default PairVerify deadline must apply the 10 s floor"
        );
        let err = session
            .handle_timeout(pv_deadline, &mut rng)
            .expect_err("PairVerify stall past deadline must fail");
        assert!(is_handshake_timeout_error(&err));
        assert!(session.is_closed());

        // Custom rtsp_step_timeout_ns > 10 s extends PairVerify deadline; < 10 s keeps 10 s floor.
        let mut slow_session = AirPlay2Session::new(
            AirPlay2SessionConfig::new(
                device.clone(),
                AirPlay2Auth::PairedCredential(cred.clone()),
            )
            .with_rtsp_step_timeout_ns(15_000_000_000),
        );
        let _ = drain_all_outputs(&mut slow_session);
        slow_session
            .handle_input(
                2_000_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("start slow pair-verify");
        assert_eq!(
            slow_session.poll_timeout(),
            Some(2_000_000_000 + 15_000_000_000)
        );

        let mut short_session = AirPlay2Session::new(
            AirPlay2SessionConfig::new(device, AirPlay2Auth::PairedCredential(cred))
                .with_rtsp_step_timeout_ns(4_000_000_000),
        );
        let _ = drain_all_outputs(&mut short_session);
        short_session
            .handle_input(
                3_000_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 0, 2, 10]),
                },
                &mut rng,
            )
            .expect("start short pair-verify");
        assert_eq!(
            short_session.poll_timeout(),
            Some(3_000_000_000 + 10_000_000_000)
        );
    }

    #[test]
    fn test_audio_only_session_respects_arrival_to_render_latency_and_apple_0xd5_nack() {
        for (is_audio_only, render_ms, expected_lead) in [
            (true, 108u64, 13_582u32), // Apple TV Audio-Only: 108 + 200 = 308 ms @ 44.1 kHz
            (false, 27u64, LOW_LATENCY_PLAYOUT_LEAD_SAMPLES), // Mirror Display: 27 + 70 <= 100 ms -> exact 100.0 ms
        ] {
            let mut rng = DeterministicRng::new(0xA0_1080 + u64::from(is_audio_only));
            let client_sk = SigningKey::from_bytes(&[0x31u8; 32]);
            let server_sk = SigningKey::from_bytes(&[0x32u8; 32]);
            let dev = DiscoveredDevice {
                id: "02:AA:BB:CC:DD:51".to_string(),
                name: "Living Room".to_string(),
                host_name: "Living-Room.local".to_string(),
                ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51)),
                port: 7000,
                model: "AppleTV11,1".to_string(),
                features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
                status_flags: AirPlayStatusFlags(0),
                public_key_hex: None,
                pairing_id: None,
                source_version: Some("1005.13.2".to_string()),
                max_display_mode: Some((1920, 1080, 60)),
                keep_alive_send_stats_as_body: true,
                realtime_audio_formats: 0x0004_0800,
                discovery_source: DiscoverySource::DirectIpGetInfo,
            };
            let cred = DeviceCredential {
                device_id: dev.id.clone(),
                device_name: dev.name.clone(),
                client_uuid: "throwbeam-audio-only-lead-test".to_string(),
                client_ltsk_hex: encode_hex(&client_sk.to_bytes()),
                client_ltpk_hex: encode_hex(&client_sk.verifying_key().to_bytes()),
                device_ltpk_hex: encode_hex(&server_sk.verifying_key().to_bytes()),
                paired_at_unix: 1_700_000_000,
            };

            let cfg = if is_audio_only {
                AirPlay2SessionConfig::new_audio_only(dev, AirPlay2Auth::PairedCredential(cred))
            } else {
                AirPlay2SessionConfig::new(dev, AirPlay2Auth::PairedCredential(cred))
            };
            let mut session = AirPlay2Session::new(cfg);
            let _ = drain_all_outputs(&mut session);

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
                .expect("ctrl connected");

            // Pair-Verify V1 -> V2 -> V3 -> V4
            let v1_wire = take_tcp_bytes(&drain_all_outputs(&mut session), ChannelId::ControlTcp);
            let mut http_srv = HttpByteDecoder::new();
            http_srv.feed(&v1_wire);
            let v1_msg = http_srv.next_message().expect("v1").expect("v1 msg");
            let v1_tlv = decode_tlv8(&v1_msg.body).expect("v1 tlv");
            let client_eph_pub: [u8; 32] = v1_tlv
                .get(&TLV_PUBLIC_KEY)
                .expect("v1 pk")
                .as_slice()
                .try_into()
                .expect("32B");
            let srv_eph_sk = StaticSecret::from([0x77u8; 32]);
            let srv_eph_pub = PublicKey::from(&srv_eph_sk).to_bytes();
            let shared = srv_eph_sk
                .diffie_hellman(&PublicKey::from(client_eph_pub))
                .to_bytes();
            let verify_key = hkdf_sha512_32(
                &shared,
                b"Pair-Verify-Encrypt-Salt",
                b"Pair-Verify-Encrypt-Info",
            )
            .expect("verify key");
            let mut srv_sig_msg = Vec::new();
            srv_sig_msg.extend_from_slice(&srv_eph_pub);
            srv_sig_msg.extend_from_slice(b"02:AA:BB:CC:DD:51");
            srv_sig_msg.extend_from_slice(&client_eph_pub);
            let srv_sig = server_sk.sign(&srv_sig_msg).to_bytes();
            let v2_plain = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:51".to_vec()),
                TlvItem::new(TLV_SIGNATURE, srv_sig.to_vec()),
            ]);
            let v2_enc = ChaCha20Poly1305::new(Key::from_slice(&verify_key))
                .encrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                    v2_plain.as_slice(),
                )
                .expect("enc v2");
            let v2_wire = build_http_tlv_ok_bytes(&encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 2),
                TlvItem::new(TLV_PUBLIC_KEY, srv_eph_pub.to_vec()),
                TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
            ]));
            now_ns += 1_000_000;
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &v2_wire,
                    },
                    &mut rng,
                )
                .expect("v2");
            let _ = drain_all_outputs(&mut session);

            let v4_wire = build_http_tlv_ok_bytes(&encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]));
            now_ns += 1_000_000;
            session
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &v4_wire,
                    },
                    &mut rng,
                )
                .expect("v4");

            let (c2s, s2c) = derive_hap_control_keys(&shared).expect("hap keys");
            let mut srv_hap = HapCodec::new(&s2c, &c2s);
            let mut ctrl_http = HttpByteDecoder::new();

            let next_req = |session: &mut AirPlay2Session,
                            now_ns: &mut TimestampNs,
                            srv_hap: &mut HapCodec,
                            ctrl_http: &mut HttpByteDecoder,
                            rng: &mut dyn RngSource|
             -> (String, u32, Vec<ProtocolOutput>) {
                let mut collected = Vec::new();
                for _ in 0..8 {
                    let outs = drain_all_outputs(session);
                    for out in outs {
                        match &out {
                            ProtocolOutput::BindUdp { channel } => {
                                let ch = *channel;
                                *now_ns += 100_000;
                                session
                                    .handle_input(
                                        *now_ns,
                                        ProtocolInput::UdpBound {
                                            channel: ch,
                                            local_port: 54_300,
                                        },
                                        rng,
                                    )
                                    .expect("udp bound");
                            }
                            ProtocolOutput::SendTcp {
                                channel: ChannelId::ControlTcp,
                                bytes,
                            } => {
                                srv_hap.feed_ciphertext(bytes);
                                while let Some(p) = srv_hap.poll_plaintext().expect("dec") {
                                    ctrl_http.feed(&p);
                                }
                                if let Some(msg) = ctrl_http.next_message().expect("http") {
                                    let cseq: u32 =
                                        msg.header("cseq").expect("cseq").parse().expect("u32");
                                    let method = msg.method.expect("method");
                                    collected.push(out);
                                    return (method, cseq, collected);
                                }
                            }
                            _ => {}
                        }
                        collected.push(out);
                    }
                }
                panic!("expected next RTSP request");
            };

            let send_rtsp = |session: &mut AirPlay2Session,
                             now_ns: &mut TimestampNs,
                             srv_hap: &mut HapCodec,
                             cseq: u32,
                             body: Option<&[u8]>,
                             rng: &mut dyn RngSource| {
                let raw = match body {
                    Some(b) => {
                        let mut v = format!(
                            "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                            b.len()
                        )
                        .into_bytes();
                        v.extend_from_slice(b);
                        v
                    }
                    None => format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n")
                        .into_bytes(),
                };
                *now_ns += 1_000_000;
                let enc = srv_hap.encrypt_bytes(&raw).expect("enc resp");
                session
                    .handle_input(
                        *now_ns,
                        ProtocolInput::TcpBytes {
                            channel: ChannelId::ControlTcp,
                            data: &enc,
                        },
                        rng,
                    )
                    .expect("feed resp");
            };

            // 1. OPTIONS *
            let (m, c, _) = next_req(
                &mut session,
                &mut now_ns,
                &mut srv_hap,
                &mut ctrl_http,
                &mut rng,
            );
            assert_eq!(m, "OPTIONS");
            send_rtsp(&mut session, &mut now_ns, &mut srv_hap, c, None, &mut rng);

            // 2. Phase 1 Control SETUP -> skipRecord: true, NTP
            let (m, c, _) = next_req(
                &mut session,
                &mut now_ns,
                &mut srv_hap,
                &mut ctrl_http,
                &mut rng,
            );
            assert_eq!(m, "SETUP");
            let p1_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
                "skipRecord".to_string(),
                BplistValue::Bool(true),
            )])));
            send_rtsp(
                &mut session,
                &mut now_ns,
                &mut srv_hap,
                c,
                Some(&p1_body),
                &mut rng,
            );

            // 3. Phase 2 Audio SETUP -> Feature 59 streamConnections + arrivalToRenderLatencyMs
            let (m, c, _) = next_req(
                &mut session,
                &mut now_ns,
                &mut srv_hap,
                &mut ctrl_http,
                &mut rng,
            );
            assert_eq!(m, "SETUP");
            let p2_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
                "streams".to_string(),
                BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                    ("type".to_string(), BplistValue::UInt(96)),
                    (
                        "arrivalToRenderLatencyMs".to_string(),
                        BplistValue::UInt(render_ms),
                    ),
                    (
                        "streamConnections".to_string(),
                        BplistValue::Dict(BTreeMap::from([
                            (
                                "streamConnectionTypeRTP".to_string(),
                                BplistValue::Dict(BTreeMap::from([(
                                    "streamConnectionKeyPort".to_string(),
                                    BplistValue::UInt(57_100),
                                )])),
                            ),
                            (
                                "streamConnectionTypeRTCP".to_string(),
                                BplistValue::Dict(BTreeMap::from([(
                                    "streamConnectionKeyPort".to_string(),
                                    BplistValue::UInt(57_101),
                                )])),
                            ),
                        ])),
                    ),
                ]))]),
            )])));
            send_rtsp(
                &mut session,
                &mut now_ns,
                &mut srv_hap,
                c,
                Some(&p2_body),
                &mut rng,
            );

            assert_eq!(
                session.arrival_to_render_latency_ms(),
                Some(render_ms as u32)
            );
            assert_eq!(session.audio_playout_lead_samples(), Some(expected_lead));

            // Initial 0x90 0xD4 TimeAnnounce must already carry exact `expected_lead`
            let outs_p2 = drain_all_outputs(&mut session);
            let init_d4 = outs_p2
                .iter()
                .find_map(|o| match o {
                    ProtocolOutput::SendUdp {
                        channel: ChannelId::AudioControlUdp,
                        bytes,
                        ..
                    } if bytes.len() == NTP_SYNC_PACKET_LEN && bytes[1] == NTP_PAYLOAD_TYPE => {
                        Some(bytes.clone())
                    }
                    _ => None,
                })
                .expect("initial 0x90 0xD4 emitted after Phase 2 SETUP");
            let parsed_init = unpack_ntp_time_announce(&init_d4).expect("unpack init 0xD4");
            assert!(parsed_init.is_first);
            assert_eq!(
                parsed_init.next_rtp.wrapping_sub(parsed_init.playhead_rtp),
                expected_lead
            );

            if is_audio_only {
                // Push first live audio frame after 250 ms PipeWire startup delay -> re-anchor 0x90 0xD4
                now_ns += 250_000_000;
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
                    .expect("enqueue first audio frame");
                let outs_a1 = drain_all_outputs(&mut session);
                let reanchor_d4 = outs_a1
                    .iter()
                    .find_map(|o| match o {
                        ProtocolOutput::SendUdp {
                            channel: ChannelId::AudioControlUdp,
                            bytes,
                            ..
                        } if bytes.len() == NTP_SYNC_PACKET_LEN && bytes[1] == NTP_PAYLOAD_TYPE => {
                            Some(bytes.clone())
                        }
                        _ => None,
                    })
                    .expect("re-anchor 0x90 0xD4 on first audio frame");
                let parsed_re = unpack_ntp_time_announce(&reanchor_d4).expect("unpack reanchor");
                assert!(parsed_re.is_first);
                assert_eq!(
                    parsed_re.next_rtp.wrapping_sub(parsed_re.playhead_rtp),
                    expected_lead
                );

                // Inject real Apple TV 8-byte RTCP 0xD5 NACK for seq 1 (rtcp_len=1, seq=1, count=1)
                let apple_d5 = [
                    0x80u8,
                    RTP_PAYLOAD_TYPE_NACK,
                    0x00,
                    0x01,
                    0x00,
                    0x01,
                    0x00,
                    0x01,
                ];
                now_ns += 10_000_000;
                session
                    .handle_input(
                        now_ns,
                        ProtocolInput::UdpDatagram {
                            channel: ChannelId::AudioControlUdp,
                            src_port: 57_101,
                            data: &apple_d5,
                        },
                        &mut rng,
                    )
                    .expect("handle Apple 0xD5 NACK");
                let outs_nack = drain_all_outputs(&mut session);
                let resends: Vec<&Vec<u8>> = outs_nack
                    .iter()
                    .filter_map(|o| match o {
                        ProtocolOutput::SendUdp {
                            channel: ChannelId::AudioControlUdp,
                            bytes,
                            ..
                        } if bytes.len() > 4 && bytes[1] == RTP_PAYLOAD_TYPE_RESEND => Some(bytes),
                        _ => None,
                    })
                    .collect();
                assert_eq!(resends.len(), 1);
                assert_eq!(
                    &resends[0][..4],
                    &[0x80, RTP_PAYLOAD_TYPE_RESEND, 0x00, 0x01]
                );
            }
        }
    }

    #[test]
    fn test_require_paired_blocks_transient_and_pair_verify_key_mismatch_never_downgrades() {
        let device = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:77".to_string(),
            name: "Living Room TV".to_string(),
            host_name: "Living-Room.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)),
            port: 7000,
            model: "AppleTV14,1".to_string(),
            features: AirPlayFeatures(0x3C17_7FDE_4A7F_DFD5),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: None,
            pairing_id: None,
            source_version: Some("1005.13.2".to_string()),
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::MdnsMulticast,
        };

        // 1. recommended_auth_strategy_with_policy(..., require_paired = true) refuses TransientPin3939.
        assert!(matches!(
            recommended_auth_strategy_with_policy(&device, None, true),
            AirPlay2Auth::InteractiveOnScreenPin
        ));
        assert!(matches!(
            recommended_auth_strategy_with_policy(&device, None, false),
            AirPlay2Auth::TransientPin3939
        ));

        // 2. AirPlay2Session with require_paired = true hard-blocks TransientPin3939 before sending M1.
        let mut rng = DeterministicRng::new(0x1234_ABCD);
        let cfg = AirPlay2SessionConfig::new(device.clone(), AirPlay2Auth::TransientPin3939)
            .with_require_paired(true);
        let mut session = AirPlay2Session::new(cfg);
        let _ = drain_all_outputs(&mut session);
        let err = session
            .handle_input(
                1_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 168, 1, 10]),
                },
                &mut rng,
            )
            .expect_err("require_paired must reject TransientPin3939");
        assert!(matches!(err, CoreError::PairingFailed(_)));
        assert!(session.is_closed());
        assert_eq!(session.auth_mode(), None);
        let outs = drain_all_outputs(&mut session);
        assert!(
            !outs
                .iter()
                .any(|o| matches!(o, ProtocolOutput::SendTcp { .. })),
            "must never transmit /pair-setup M1 when require_paired rejects TransientPin3939"
        );
        assert!(outs.contains(&ProtocolOutput::CloseChannel {
            channel: ChannelId::ControlTcp,
        }));

        // 3. Pair-Verify with an attacker's Ed25519 key returns IdentityVerificationMismatch,
        //    closes the session cleanly, and never downgrades to TransientPin3939.
        let real_atv = SigningKey::from_bytes(&[0x11u8; 32]);
        let mitm_atv = SigningKey::from_bytes(&[0x99u8; 32]);
        let client_ed = SigningKey::from_bytes(&[0x22u8; 32]);
        let cred = DeviceCredential {
            device_id: device.id.clone(),
            device_name: device.name.clone(),
            client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            client_ltsk_hex: encode_hex(&client_ed.to_bytes()),
            client_ltpk_hex: encode_hex(client_ed.verifying_key().as_bytes()),
            device_ltpk_hex: encode_hex(real_atv.verifying_key().as_bytes()),
            paired_at_unix: 1_760_000_000,
        };
        let mut pv_session = AirPlay2Session::new(AirPlay2SessionConfig::new(
            device,
            AirPlay2Auth::PairedCredential(cred),
        ));
        let _ = drain_all_outputs(&mut pv_session);
        pv_session
            .handle_input(
                2_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    local_ip: Some([192, 168, 1, 10]),
                },
                &mut rng,
            )
            .expect("start Pair-Verify V1");
        let v1_tx = take_tcp_bytes(&drain_all_outputs(&mut pv_session), ChannelId::ControlTcp);
        let v1_tlv = decode_tlv8(&decode_single_http(&v1_tx).body).expect("v1 tlv");
        let mut cli_xpub = [0u8; 32];
        cli_xpub.copy_from_slice(v1_tlv.get(&TLV_PUBLIC_KEY).expect("v1 xpub"));

        let srv_xsec = StaticSecret::from([0x55u8; 32]);
        let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
        let shared = srv_xsec
            .diffie_hellman(&PublicKey::from(cli_xpub))
            .to_bytes();
        let vkey = hkdf_sha512_32(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("vkey");
        let vaead = ChaCha20Poly1305::new(Key::from_slice(&vkey));
        let mut v2_msg = Vec::new();
        v2_msg.extend_from_slice(&srv_xpub);
        v2_msg.extend_from_slice(b"02:AA:BB:CC:DD:77");
        v2_msg.extend_from_slice(&cli_xpub);
        let mitm_sig = mitm_atv.sign(&v2_msg);
        let v2_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, b"02:AA:BB:CC:DD:77".to_vec()),
            TlvItem::new(TLV_SIGNATURE, mitm_sig.to_bytes().to_vec()),
        ]);
        let v2_enc = vaead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                Payload {
                    msg: &v2_sub,
                    aad: &[],
                },
            )
            .expect("v2 enc");
        let v2_http = build_http_tlv_ok_bytes(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
            TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
        ]));
        let mitm_err = pv_session
            .handle_input(
                3_000_000,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &v2_http,
                },
                &mut rng,
            )
            .expect_err("MITM Ed25519 signature must fail verification");
        assert!(is_identity_verification_mismatch_error(&mitm_err));
        assert!(!is_credential_rejected_error(&mitm_err));
        assert!(!is_handshake_timeout_error(&mitm_err));
        assert!(pv_session.is_closed());
        assert_eq!(pv_session.auth_mode(), None);
    }

    #[test]
    fn test_rtsp_metadata_artwork_progress_tolerates_non_200_receiver_replies() {
        let mut rng = DeterministicRng::new(0xFACE_B00C);
        let shared = vec![0x44u8; 32];
        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("hap keys");
        let mut srv_hap = HapCodec::new(&s2c, &c2s);
        let clock = Arc::new(TimingClock::new(0, 0));
        let mut rtsp = RtspSignalingMachine::new(
            HapCodec::new(&c2s, &s2c),
            shared,
            "02:AA:BB:CC:DD:88",
            "192.168.1.88:7000",
            false,
            Some([192, 168, 1, 10]),
            clock,
            &mut rng,
        )
        .expect("rtsp");
        rtsp.set_stream_mode(SessionStreamMode::AudioOnly);
        rtsp.start_at(1_000_000).expect("start");

        // Helper to decrypt client request and inject a scripted RTSP reply.
        let mut feed_reply = |rtsp: &mut RtspSignalingMachine,
                              rng: &mut DeterministicRng,
                              status: u16,
                              body: &[u8],
                              now: u64| {
            let mut req_ct = Vec::new();
            while let Some(out) = rtsp.poll_output() {
                if let ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } = out
                {
                    req_ct.extend_from_slice(&bytes);
                }
            }
            srv_hap.feed_ciphertext(&req_ct);
            let mut req_plain = Vec::new();
            while let Some(pt) = srv_hap.poll_plaintext().expect("decrypt") {
                req_plain.extend_from_slice(&pt);
            }
            let msg = decode_single_http(&req_plain);
            let cseq = msg.header("cseq").unwrap_or("1");
            let mut resp = format!(
                "RTSP/1.0 {status} Status\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            resp.extend_from_slice(body);
            let resp_ct = srv_hap.encrypt_bytes(&resp).expect("enc resp");
            rtsp.handle_input(
                now,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &resp_ct,
                },
                rng,
            )
            .expect("handle reply");
            msg
        };

        // Drive Options -> TimingUdp bind -> Phase1 -> AudioCtrl bind -> Phase2 -> RECORD -> Vol1 -> Vol2 -> Streaming
        feed_reply(&mut rtsp, &mut rng, 200, &[], 2_000_000);
        rtsp.handle_input(
            3_000_000,
            ProtocolInput::UdpBound {
                channel: ChannelId::TimingUdp,
                local_port: 51000,
            },
            &mut rng,
        )
        .expect("timing bound");
        let p1_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
            "skipRecord".to_string(),
            BplistValue::Bool(true),
        )])));
        feed_reply(&mut rtsp, &mut rng, 200, &p1_body, 4_000_000);
        rtsp.handle_input(
            5_000_000,
            ProtocolInput::UdpBound {
                channel: ChannelId::AudioControlUdp,
                local_port: 51001,
            },
            &mut rng,
        )
        .expect("audio ctrl bound");
        let p2_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(96)),
                ("dataPort".to_string(), BplistValue::UInt(6000)),
                ("controlPort".to_string(), BplistValue::UInt(6001)),
            ]))]),
        )])));
        feed_reply(&mut rtsp, &mut rng, 200, &p2_body, 6_000_000);
        feed_reply(&mut rtsp, &mut rng, 200, &[], 7_000_000); // Vol1
        feed_reply(&mut rtsp, &mut rng, 200, &[], 8_000_000); // Vol2
        assert!(rtsp.is_streaming());

        // Send DMAP, artwork, and progress SET_PARAMETERs and reply with 415/501/451: stream stays alive!
        let meta = NowPlayingMetadata::new("Test Song").with_artist("Tester");
        rtsp.set_dmap_metadata(&meta, 123_456).expect("send dmap");
        let dmap_req = feed_reply(&mut rtsp, &mut rng, 415, &[], 9_000_000);
        assert_eq!(dmap_req.method.as_deref(), Some("SET_PARAMETER"));
        assert_eq!(dmap_req.header("content-type"), Some(MIME_DMAP_TAGGED));
        assert_eq!(dmap_req.header("rtp-info"), Some("rtptime=123456"));
        assert_eq!(decode_dmap_listing(&dmap_req.body).expect("dmap"), meta);
        assert!(rtsp.is_streaming());

        rtsp.set_artwork("image/jpeg", &[0xFF, 0xD8, 0xFF, 0xE0], 123_808)
            .expect("send artwork");
        let art_req = feed_reply(&mut rtsp, &mut rng, 501, &[], 10_000_000);
        assert_eq!(art_req.header("content-type"), Some(MIME_IMAGE_JPEG));
        assert_eq!(art_req.header("rtp-info"), Some("rtptime=123808"));
        assert!(rtsp.is_streaming());

        rtsp.set_progress(PlaybackProgress::new(100, 200, 300), 200)
            .expect("send progress");
        let prog_req = feed_reply(&mut rtsp, &mut rng, 451, &[], 11_000_000);
        assert_eq!(prog_req.header("content-type"), Some(MIME_TEXT_PARAMETERS));
        assert_eq!(prog_req.header("rtp-info"), Some("rtptime=200"));
        assert_eq!(prog_req.body, b"progress: 100/200/300\r\n");
        assert!(rtsp.is_streaming());
    }
}
