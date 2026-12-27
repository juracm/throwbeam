// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! AirPlay 2 multi-phase RTSP/1.0 signaling state machine (`OPTIONS`, `SETUP`, `RECORD`, `feedback`,
//! `EventTcp` plist notifications, and dual `TEARDOWN`).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::airplay2::audio::RealtimeAudioFormat;
use crate::airplay2::dmap::{
    encode_dmap_listing, validate_artwork_payload, NowPlayingMetadata, PlaybackProgress,
    MIME_DMAP_TAGGED, MIME_TEXT_PARAMETERS,
};
use crate::airplay2::hap::{HapCodec, HapStream};
use crate::airplay2::http::{HttpByteDecoder, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES};
use crate::airplay2::ntp::{TimingFallbackReason, TimingProtocol, MAX_NTP_RESPONSES_PER_SEC};
use crate::airplay2::ptp::{
    pack_ntp_timing_request, pack_ntp_timing_response, NtpTimingResponder, TimingClock,
    NTP_TIMING_PACKET_LEN, NTP_TIMING_RESP_PAYLOAD_TYPE,
};
use crate::airplay2::srp::{generate_uuid_v4, generate_uuid_v4_with_rng, read_http_response_exact};
use crate::bplist::{encode_bplist, parse_bplist, BplistValue};
use crate::discovery::DiscoveredDevice;
use crate::error::CoreError;
use crate::hex::encode_hex;
use crate::sans_io::{
    ChannelId, ProtocolInput, ProtocolOutput, RngSource, SansIoProtocol, SessionEvent, TimestampNs,
    TimingProtocolPreference,
};

/// Default periodic RTSP `POST /feedback` interval (`2.0 s` in nanoseconds).
pub const FEEDBACK_INTERVAL_NS: TimestampNs = 2_000_000_000;
/// Default periodic RTSP `OPTIONS *` clock-discipline probe interval (`4.0 s` in nanoseconds)
/// used on `"PTP"` sessions when `POST /feedback` omits `X-Apple-RequestReceivedTimestamp`.
pub const OPTIONS_PROBE_INTERVAL_NS: TimestampNs = 4_000_000_000;
/// Maximum wait time (`6.0 s` in nanoseconds) for a receiver RTSP response during pre-`Streaming`
/// handshake states (`OptionsSent`, `SetupControlSent`, `SetupAudioSent`, `SetupVideoSent`,
/// `RecordSent`, `SetParamVol1Sent`, `SetParamVol2Sent`).
pub const RTSP_HANDSHAKE_STEP_TIMEOUT_NS: TimestampNs = 6_000_000_000;
/// Relaxed per-step RTSP handshake timeout (`10.0 s` in nanoseconds) for slower third-party
/// smart TVs (Samsung Tizen, LG webOS, Roku, Sony Bravia) during `SETUP` and `RECORD`.
pub const SLOW_TV_RTSP_HANDSHAKE_STEP_TIMEOUT_NS: TimestampNs = 10_000_000_000;

/// AirPlay 2 `SET_PARAMETER` muted volume level in decibels (`-144.0 dB`).
pub const AIRPLAY_VOLUME_MUTED_DB: f32 = -144.0;
/// AirPlay 2 `SET_PARAMETER` minimum audible volume level in decibels (`-30.0 dB`).
pub const AIRPLAY_VOLUME_MIN_DB: f32 = -30.0;
/// AirPlay 2 `SET_PARAMETER` maximum (unity) volume level in decibels (`0.0 dB`).
pub const AIRPLAY_VOLUME_MAX_DB: f32 = 0.0;

/// Clamps an AirPlay 2 volume level into the wire-valid `[-144.0, 0.0]` dB range.
#[inline]
pub fn clamp_airplay_volume_db(volume_db: f32) -> f32 {
    if !volume_db.is_finite() {
        return AIRPLAY_VOLUME_MAX_DB;
    }
    if volume_db <= AIRPLAY_VOLUME_MUTED_DB {
        AIRPLAY_VOLUME_MUTED_DB
    } else {
        volume_db.clamp(AIRPLAY_VOLUME_MUTED_DB, AIRPLAY_VOLUME_MAX_DB)
    }
}

/// Maps a normalized `[0.0, 1.0]` linear slider level to AirPlay 2 decibels (`0.0` -> `-144.0 dB`
/// mute, `(0.0, 1.0]` -> `[-30.0, 0.0] dB`).
#[inline]
pub fn linear_volume_to_airplay_db(linear: f32) -> f32 {
    if !linear.is_finite() || linear <= 0.0001 {
        return AIRPLAY_VOLUME_MUTED_DB;
    }
    let clamped = linear.clamp(0.0, 1.0);
    (AIRPLAY_VOLUME_MIN_DB * (1.0 - clamped)).clamp(AIRPLAY_VOLUME_MIN_DB, AIRPLAY_VOLUME_MAX_DB)
}

/// Media stream topology negotiated by an AirPlay 2 session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SessionStreamMode {
    /// Full screen mirroring video (`streamType = 110`) paired with realtime audio (`streamType = 96`).
    #[default]
    VideoAndAudio,
    /// Audio-only casting (`streamType = 96`) with clock sync and live volume control, omitting
    /// screen mirroring (`streamType = 110`) setup and video channels entirely.
    AudioOnly,
}

impl SessionStreamMode {
    /// Returns `true` when this session negotiates a `streamType = 110` video mirroring channel.
    #[inline]
    pub const fn includes_video(self) -> bool {
        matches!(self, Self::VideoAndAudio)
    }

    /// Returns `true` when this session runs in audio-only mode (zero `streamType = 110` setup).
    #[inline]
    pub const fn is_audio_only(self) -> bool {
        matches!(self, Self::AudioOnly)
    }

    /// Selects [`Self::AudioOnly`] for audio-only speakers (e.g., HomePod) and
    /// [`Self::VideoAndAudio`] for display receivers.
    pub fn for_device(device: &DiscoveredDevice) -> Self {
        if device.is_audio_only() {
            Self::AudioOnly
        } else {
            Self::VideoAndAudio
        }
    }
}

fn describe_rtsp_failure(stage: &str, status: u16) -> String {
    let hint = match status {
        400 => " (malformed or unsupported RTSP parameters for this receiver firmware)",
        401 | 403 | 470 => {
            " (authorization required — verify AirPlay pairing/access policy on the receiver)"
        }
        404 => " (RTSP endpoint not found on this receiver)",
        453 => {
            " (receiver reported Not Enough Bandwidth / busy — another AirPlay session may already be active)"
        }
        454 => " (receiver session expired or was dismissed)",
        461 => " (receiver rejected requested timing or media transport parameters)",
        500..=599 => " (receiver internal error — retry after ensuring the TV/speaker is awake)",
        _ => "",
    };
    format!("{stage} failed (RTSP {status}){hint}")
}

#[inline]
fn parse_bplist_bool_lenient(val: &BplistValue) -> Option<bool> {
    match val {
        BplistValue::Bool(b) => Some(*b),
        BplistValue::UInt(v) => Some(*v != 0),
        BplistValue::Int(v) => Some(*v != 0),
        _ => None,
    }
}

/// Parsed RTSP/1.0 response.
#[derive(Debug, Clone)]
pub struct RtspResponse {
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Low-level RTSP/1.0 client operating over any `Read + Write` transport (typically [`HapStream<TcpStream>`]).
pub struct RtspClient<S> {
    stream: S,
    cseq: u32,
    dacp_id: String,
    active_remote: String,
}

impl<S> RtspClient<S> {
    pub fn new(stream: S) -> Result<Self, CoreError> {
        let mut dacp_bytes = [0u8; 8];
        getrandom::getrandom(&mut dacp_bytes)
            .map_err(|e| CoreError::Crypto(format!("CSPRNG failed for DACP-ID: {e}")))?;
        let dacp_id = encode_hex(&dacp_bytes).to_ascii_uppercase();

        let mut rem_bytes = [0u8; 4];
        getrandom::getrandom(&mut rem_bytes)
            .map_err(|e| CoreError::Crypto(format!("CSPRNG failed for Active-Remote: {e}")))?;
        let rem_num = 100_000_000u32 + (u32::from_be_bytes(rem_bytes) % 900_000_000u32);

        Ok(Self {
            stream,
            cseq: 0,
            dacp_id,
            active_remote: rem_num.to_string(),
        })
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }
}

impl<S: Read + Write> RtspClient<S> {
    /// Transmits a single RTSP/1.0 request with mandatory AirPlay 2 headers and reads the response.
    pub fn request(
        &mut self,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RtspResponse, CoreError> {
        self.cseq = self.cseq.wrapping_add(1);
        let mut raw = format!(
            "{method} {uri} RTSP/1.0\r\n\
             CSeq: {}\r\n\
             User-Agent: AirPlay/320.20\r\n\
             Client-Instance: {}\r\n\
             DACP-ID: {}\r\n\
             Active-Remote: {}\r\n",
            self.cseq, self.dacp_id, self.dacp_id, self.active_remote
        );

        let mut has_content_len = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-length") {
                has_content_len = true;
            }
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_content_len && !body.is_empty() {
            raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        raw.push_str("\r\n");

        self.stream.write_all(raw.as_bytes())?;
        if !body.is_empty() {
            self.stream.write_all(body)?;
        }
        self.stream.flush()?;

        let (status_code, headers, resp_body) = read_http_response_exact(&mut self.stream)?;
        Ok(RtspResponse {
            status_code,
            headers,
            body: resp_body,
        })
    }
}

/// Negotiated Phase 2 Realtime Audio (`type = 96`) stream parameters.
pub struct AudioSessionParams {
    pub data_port: u16,
    pub control_port: u16,
    pub local_control_port: u16,
    pub audio_key: [u8; 32],
    pub audio_format: RealtimeAudioFormat,
    pub redundant_audio: bool,
    /// Receiver-advertised hardware audio pipeline latency (`arrivalToRenderLatencyMs`) from
    /// Phase 2 Audio `SETUP` `200 OK`, if present (`None` when omitted).
    pub arrival_to_render_latency_ms: Option<u32>,
    pub local_control_socket: Option<UdpSocket>,
}

impl fmt::Debug for AudioSessionParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioSessionParams")
            .field("data_port", &self.data_port)
            .field("control_port", &self.control_port)
            .field("local_control_port", &self.local_control_port)
            .field("audio_key", &"[REDACTED]")
            .field("audio_format", &self.audio_format)
            .field("redundant_audio", &self.redundant_audio)
            .field(
                "arrival_to_render_latency_ms",
                &self.arrival_to_render_latency_ms,
            )
            .field(
                "has_local_control_socket",
                &self.local_control_socket.is_some(),
            )
            .finish()
    }
}

impl Drop for AudioSessionParams {
    fn drop(&mut self) {
        self.audio_key.zeroize();
    }
}

/// Negotiated Phase 3 Screen Mirroring Video (`type = 110`) stream parameters.
#[derive(Clone)]
pub struct VideoSessionParams {
    pub data_port: u16,
    pub stream_conn_id: u64,
    pub session_key: [u8; 32],
    pub session_iv: [u8; 16],
}

impl fmt::Debug for VideoSessionParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VideoSessionParams")
            .field("data_port", &self.data_port)
            .field("stream_conn_id", &self.stream_conn_id)
            .field("session_key", &"[REDACTED]")
            .field("session_iv", &"[REDACTED]")
            .finish()
    }
}

impl Drop for VideoSessionParams {
    fn drop(&mut self) {
        self.session_key.zeroize();
        self.session_iv.zeroize();
    }
}

/// Multi-phase AirPlay 2 RTSP session state machine over an encrypted HAP control channel.
#[deprecated(
    since = "0.1.0",
    note = "Use sans-I/O AirPlay2Session (with TokioAirPlay2Client) or RtspSignalingMachine instead"
)]
pub struct RtspSessionManager<S> {
    client: RtspClient<S>,
    device_id: String,
    session_uuid: String,
    target_host_port: String,
    target_ip: IpAddr,
    shared_secret: Vec<u8>,
    rtsp_session_id: u64,
    audio_conn_id: u64,
    video_conn_id: u64,
    clock: Arc<TimingClock>,
    stream_mode: SessionStreamMode,
    timing_preference: TimingProtocolPreference,
    negotiated_protocol_ptp: bool,
    timing_protocol_negotiated: Option<TimingProtocol>,
    timing_fallback_reason: Option<TimingFallbackReason>,
    timing_responder: Option<NtpTimingResponder>,
    remote_timing_port: u16,
    initial_options_obs: Option<(BTreeMap<String, String>, Duration)>,
    feedback_count: u64,
    in_session_options_enabled: bool,
    event_port: u16,
    skip_record: bool,
    preferred_audio_format: RealtimeAudioFormat,
    audio_params: Option<AudioSessionParams>,
    video_params: Option<VideoSessionParams>,
    current_volume_db: f32,
    event_stop: Arc<AtomicBool>,
    event_thread: Option<JoinHandle<()>>,
    torn_down: bool,
}

#[allow(deprecated)]
impl<S: Read + Write> RtspSessionManager<S> {
    pub fn new(
        stream: S,
        device_id: impl Into<String>,
        target_ip: IpAddr,
        target_port: u16,
        shared_secret: Vec<u8>,
    ) -> Result<Self, CoreError> {
        if shared_secret.len() < 32 {
            return Err(CoreError::Crypto(format!(
                "RTSP session shared_secret too short: {} bytes (minimum 32)",
                shared_secret.len()
            )));
        }
        let client = RtspClient::new(stream)?;
        let initial_audio_id = random_positive_u64()?;
        let video_conn_id = random_positive_u64()?;
        let session_uuid = generate_uuid_v4()?;
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);

        Ok(Self {
            client,
            device_id: device_id.into(),
            session_uuid,
            target_host_port: SocketAddr::new(target_ip, target_port).to_string(),
            target_ip,
            shared_secret,
            rtsp_session_id: initial_audio_id,
            audio_conn_id: initial_audio_id,
            video_conn_id,
            clock,
            stream_mode: SessionStreamMode::VideoAndAudio,
            timing_preference: TimingProtocolPreference::NtpWithPtpFallback,
            negotiated_protocol_ptp: false,
            timing_protocol_negotiated: None,
            timing_fallback_reason: None,
            timing_responder: None,
            remote_timing_port: 0,
            initial_options_obs: None,
            feedback_count: 0,
            in_session_options_enabled: true,
            event_port: 0,
            skip_record: false,
            preferred_audio_format: RealtimeAudioFormat::Alac44kHz16BitStereo,
            audio_params: None,
            video_params: None,
            current_volume_db: AIRPLAY_VOLUME_MAX_DB,
            event_stop: Arc::new(AtomicBool::new(false)),
            event_thread: None,
            torn_down: false,
        })
    }

    /// Configures whether this session negotiates `VideoAndAudio` or `AudioOnly` (`streamType = 96` only).
    pub fn set_stream_mode(&mut self, mode: SessionStreamMode) {
        self.stream_mode = mode;
    }

    /// Returns the configured [`SessionStreamMode`].
    pub fn stream_mode(&self) -> SessionStreamMode {
        self.stream_mode
    }

    /// Returns the active negotiated [`TimingProtocol`] once Phase 1 Control `SETUP` completes.
    pub fn active_timing_protocol(&self) -> Option<TimingProtocol> {
        self.timing_protocol_negotiated
    }

    /// Returns the diagnostic [`TimingFallbackReason`] if NTP was selected or fallen back to.
    pub fn timing_fallback_reason(&self) -> Option<TimingFallbackReason> {
        self.timing_fallback_reason
    }

    /// Records a diagnostic [`TimingFallbackReason`] (e.g., `ReceiverLacksPtp` or `LocalPtpSyncFailed`).
    pub fn set_timing_fallback_reason(&mut self, reason: Option<TimingFallbackReason>) {
        self.timing_fallback_reason = reason;
    }

    /// Returns the most recently requested volume level in AirPlay decibels (`[-144.0, 0.0]`).
    pub fn volume_db(&self) -> f32 {
        self.current_volume_db
    }

    /// Sends a live `SET_PARAMETER` `volume: <dB>\r\n` adjustment over the encrypted HAP control
    /// channel. Non-200 responses from fixed-volume line-out receivers are tolerated gracefully.
    pub fn set_volume_db(&mut self, volume_db: f32) -> Result<(), CoreError> {
        let clamped = clamp_airplay_volume_db(volume_db);
        self.current_volume_db = clamped;
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        let body = format!("volume: {clamped:.6}\r\n");
        let tx_inst = std::time::Instant::now();
        let resp = self.client.request(
            "SET_PARAMETER",
            &uri,
            &[("Content-Type", "text/parameters")],
            body.as_bytes(),
        )?;
        if resp.status_code == 200 && self.negotiated_protocol_ptp {
            self.clock
                .observe_rtsp_headers(&resp.headers, Some(tx_inst.elapsed()));
        }
        Ok(())
    }

    /// Configures the Phase 1 Control `SETUP` timing protocol preference (`"NTP"` primary with
    /// automatic `"PTP"` fallback by default).
    pub fn set_timing_preference(&mut self, pref: TimingProtocolPreference) {
        self.timing_preference = pref;
        let use_ptp = matches!(
            pref,
            TimingProtocolPreference::PtpWithNtpFallback | TimingProtocolPreference::PtpOnly
        );
        self.negotiated_protocol_ptp = use_ptp;
        self.clock.set_sender_master(!use_ptp);
    }

    /// Returns `true` if Phase 1 Control `SETUP` negotiated `"timingProtocol": "PTP"`, or `false`
    /// if `"timingProtocol": "NTP"` is active.
    pub fn negotiated_protocol_ptp(&self) -> bool {
        self.negotiated_protocol_ptp
    }

    /// Returns the bound local `"timingPort"` for active `"NTP"` sessions (`0` in `"PTP"` mode).
    pub fn local_timing_port(&self) -> u16 {
        self.timing_responder
            .as_ref()
            .map_or(0, NtpTimingResponder::local_port)
    }

    /// Returns the receiver's advertised `"timingPort"` from Phase 1 Control `SETUP` `200 OK`
    /// (`0` if omitted or in `"PTP"` mode).
    pub fn remote_timing_port(&self) -> u16 {
        self.remote_timing_port
    }

    /// Returns the number of `32`-byte `0xD3` NTP timing responses sent on `"timingPort"`.
    pub fn ntp_timing_responses_sent(&self) -> u64 {
        self.timing_responder
            .as_ref()
            .map_or(0, NtpTimingResponder::responses_sent)
    }

    /// Returns whether defense-in-depth in-session `OPTIONS *` timing probes remain enabled.
    pub fn in_session_options_enabled(&self) -> bool {
        self.in_session_options_enabled
    }

    /// Sets the preferred lossless `streamType = 96` audio format (`48 kHz` ALAC, `48 kHz` LPCM,
    /// or `44.1 kHz` ALAC) probed first in [`Self::setup_audio`]. If the receiver rejects `48 kHz`,
    /// `setup_audio` automatically falls back to `44.1 kHz` ALAC (`0x40000`).
    pub fn set_preferred_audio_format(&mut self, format: RealtimeAudioFormat) {
        self.preferred_audio_format = format;
    }

    /// Returns the negotiated (or pre-negotiation preferred) `streamType = 96` audio format.
    pub fn negotiated_audio_codec(&self) -> RealtimeAudioFormat {
        self.audio_params
            .as_ref()
            .map_or(self.preferred_audio_format, |a| a.audio_format)
    }

    /// Returns the negotiated (or pre-negotiation preferred) `streamType = 96` sample rate.
    pub fn negotiated_audio_sample_rate(&self) -> u32 {
        self.negotiated_audio_codec().sample_rate()
    }

    pub fn clock(&self) -> Arc<TimingClock> {
        Arc::clone(&self.clock)
    }

    pub fn shared_secret(&self) -> &[u8] {
        &self.shared_secret
    }

    pub fn event_port(&self) -> u16 {
        self.event_port
    }

    pub fn skip_record(&self) -> bool {
        self.skip_record
    }

    pub fn audio_params(&self) -> Option<&AudioSessionParams> {
        self.audio_params.as_ref()
    }

    pub fn take_local_audio_control_socket(&mut self) -> Option<UdpSocket> {
        self.audio_params
            .as_mut()
            .and_then(|p| p.local_control_socket.take())
    }

    pub fn video_params(&self) -> Option<&VideoSessionParams> {
        self.video_params.as_ref()
    }

    /// Sends `OPTIONS * RTSP/1.0` to verify HAP channel encryption and receiver readiness.
    pub fn options(&mut self) -> Result<(), CoreError> {
        let tx_inst = std::time::Instant::now();
        let resp = self.client.request("OPTIONS", "*", &[], &[])?;
        let rtt = tx_inst.elapsed();
        if matches!(resp.status_code, 405 | 501) {
            self.in_session_options_enabled = false;
            return Ok(());
        }
        if resp.status_code != 200 {
            return Err(CoreError::RtspStatus {
                status: resp.status_code,
                message: describe_rtsp_failure("OPTIONS *", resp.status_code),
            });
        }
        let initial_ptp = matches!(
            self.timing_preference,
            TimingProtocolPreference::PtpWithNtpFallback | TimingProtocolPreference::PtpOnly
        );
        if initial_ptp {
            self.clock.set_sender_master(false);
            self.clock.observe_rtsp_headers(&resp.headers, Some(rtt));
        } else {
            self.clock.set_sender_master(true);
            self.initial_options_obs = Some((resp.headers, rtt));
        }
        Ok(())
    }

    /// Sends an encrypted `GET /info RTSP/1.0` over the HAP control channel.
    pub fn get_info(&mut self) -> Result<BplistValue, CoreError> {
        let resp = self.client.request("GET", "/info", &[], &[])?;
        if resp.status_code != 200 {
            return Err(CoreError::RtspStatus {
                status: resp.status_code,
                message: "GET /info over HAP failed".to_string(),
            });
        }
        parse_bplist(&resp.body)
    }

    /// Phase 1: Control & Unprivileged Timing `SETUP` (`"timingProtocol": "NTP"` primary with
    /// pre-bound `"timingPort"` `0xD2 -> 0xD3` responder and seamless fallback to `"PTP"` on the
    /// same RTSP session if rejected).
    pub fn setup_control(&mut self, local_ipv4: Option<Ipv4Addr>) -> Result<(), CoreError> {
        let local_octets = local_ipv4.map(|ip| ip.octets());
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        let attempts: &[bool] = match self.timing_preference {
            TimingProtocolPreference::NtpWithPtpFallback => &[false, true],
            TimingProtocolPreference::PtpWithNtpFallback => &[true, false],
            TimingProtocolPreference::NtpOnly => &[false],
            TimingProtocolPreference::PtpOnly => &[true],
        };

        let mut negotiated: Option<(bool, RtspResponse, Duration)> = None;
        let mut implicit_ntp_fallback: Option<(RtspResponse, Duration)> = None;
        let mut last_status = 500u16;
        let mut ptp_rejected_status: Option<u16> = None;

        for &use_ptp in attempts {
            let local_timing_port = if use_ptp {
                if let Some(mut responder) = self.timing_responder.take() {
                    responder.stop();
                }
                self.clock.set_sender_master(false);
                if let Some((opt_hdrs, opt_rtt)) = self.initial_options_obs.take() {
                    self.clock.observe_rtsp_headers(&opt_hdrs, Some(opt_rtt));
                }
                0
            } else {
                self.clock.set_sender_master(true);
                if self.timing_responder.is_none() {
                    let responder = NtpTimingResponder::bind_and_start_for_peer(
                        self.target_ip,
                        Arc::clone(&self.clock),
                    )?;
                    self.timing_responder = Some(responder);
                }
                self.local_timing_port()
            };

            let body = encode_control_setup_plist(
                &self.device_id,
                &self.session_uuid,
                local_octets,
                use_ptp,
                local_timing_port,
                self.stream_mode.includes_video(),
            );
            let tx_inst = std::time::Instant::now();
            let resp = self.client.request(
                "SETUP",
                &uri,
                &[("Content-Type", "application/x-apple-binary-plist")],
                &body,
            )?;
            let rtt = tx_inst.elapsed();
            last_status = resp.status_code;
            if resp.status_code == 200 {
                // If the receiver returned 200 OK to our PTP Phase 1 SETUP but implicitly
                // downgraded the session to NTP, bind our local `timingPort` and re-send a clean
                // Phase 1 NTP SETUP (falling back to the initial 200 OK if a quirky receiver
                // rejects duplicate Phase 1 SETUP) so the receiver knows our `timingPort` and
                // calibrates via `0xD2 -> 0xD3` instead of running half-NTP!
                let mut implicit_downgrade = false;
                if use_ptp && !resp.body.is_empty() {
                    if let Ok(parsed) = parse_bplist(&resp.body) {
                        if let Some(dict) = parsed.as_dict() {
                            let tp = parse_optional_port_u16(
                                dict,
                                "timingPort",
                                "Phase 1 Control SETUP",
                            )?
                            .unwrap_or(0);
                            let resp_timing_proto = dict
                                .get("timingProtocol")
                                .and_then(BplistValue::as_str)
                                .map(str::trim);
                            implicit_downgrade = is_receiver_forced_ntp_downgrade(
                                true,
                                self.timing_preference,
                                resp_timing_proto,
                                tp,
                                dict.contains_key("timingPeerInfo"),
                                dict.contains_key("timingPeerList"),
                            );
                        }
                    }
                }
                if implicit_downgrade {
                    ptp_rejected_status = Some(200);
                    self.timing_fallback_reason =
                        Some(TimingFallbackReason::ReceiverRejectedPtpSetup { status: 200 });
                    implicit_ntp_fallback = Some((resp, rtt));
                    continue;
                }
                negotiated = Some((use_ptp, resp, rtt));
                break;
            }
            if use_ptp {
                ptp_rejected_status = Some(resp.status_code);
            } else if implicit_ntp_fallback.is_some() {
                // Quirky receiver rejected duplicate Phase 1 NTP SETUP after an implicit 200 OK
                // downgrade: keep our newly bound `timing_responder` alive and fall back to the
                // initial 200 OK response (still sending the outbound `0xD2` hole-punch below).
                break;
            } else if let Some(mut responder) = self.timing_responder.take() {
                responder.stop();
            }
        }

        let Some((mut use_ptp, resp, rtt)) =
            negotiated.or_else(|| implicit_ntp_fallback.map(|(resp, rtt)| (false, resp, rtt)))
        else {
            return Err(CoreError::RtspStatus {
                status: last_status,
                message: describe_rtsp_failure("Phase 1 Control SETUP", last_status),
            });
        };

        self.negotiated_protocol_ptp = use_ptp;
        self.remote_timing_port = 0;

        if !resp.body.is_empty() {
            let parsed = parse_bplist(&resp.body)?;
            if let Some(dict) = parsed.as_dict() {
                if let Some(ep) =
                    parse_optional_port_u16(dict, "eventPort", "Phase 1 Control SETUP")?
                {
                    self.event_port = ep;
                }
                if let Some(tp) =
                    parse_optional_port_u16(dict, "timingPort", "Phase 1 Control SETUP")?
                {
                    self.remote_timing_port = tp;
                }
                if let Some(sr) = dict.get("skipRecord").and_then(parse_bplist_bool_lenient) {
                    self.skip_record = sr;
                }
                let resp_timing_proto = dict
                    .get("timingProtocol")
                    .and_then(BplistValue::as_str)
                    .map(str::trim);
                let has_ptp_peer_info = dict.contains_key("timingPeerInfo");
                let has_ptp_peer_list = dict.contains_key("timingPeerList");
                let receiver_forced_ntp = is_receiver_forced_ntp_downgrade(
                    use_ptp,
                    self.timing_preference,
                    resp_timing_proto,
                    self.remote_timing_port,
                    has_ptp_peer_info,
                    has_ptp_peer_list,
                );
                if receiver_forced_ntp {
                    use_ptp = false;
                    self.negotiated_protocol_ptp = false;
                    self.clock.set_sender_master(true);
                    self.timing_fallback_reason =
                        Some(TimingFallbackReason::ReceiverRejectedPtpSetup { status: 200 });
                    if self.timing_responder.is_none() {
                        if let Ok(responder) = NtpTimingResponder::bind_and_start_for_peer(
                            self.target_ip,
                            Arc::clone(&self.clock),
                        ) {
                            self.timing_responder = Some(responder);
                        }
                    }
                } else if use_ptp {
                    let mut clock_id = 0u64;
                    if let Some(tpi) = dict.get("timingPeerInfo").and_then(BplistValue::as_dict) {
                        if let Some(cid) = tpi.get("ClockID").and_then(BplistValue::as_u64) {
                            clock_id = cid;
                        }
                    }
                    if clock_id == 0 {
                        if let Some(tpl) =
                            dict.get("timingPeerList").and_then(BplistValue::as_array)
                        {
                            for entry in tpl {
                                if let Some(cid) = entry
                                    .as_dict()
                                    .and_then(|d| d.get("ClockID"))
                                    .and_then(BplistValue::as_u64)
                                {
                                    if cid != 0 {
                                        clock_id = cid;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if clock_id != 0 {
                        self.clock.set_timeline_id(clock_id);
                    }
                }
            }
        }

        if use_ptp {
            self.clock.observe_rtsp_headers(&resp.headers, Some(rtt));
            self.timing_protocol_negotiated = Some(TimingProtocol::Ptp);
        } else {
            self.timing_protocol_negotiated = Some(TimingProtocol::Ntp);
            if self.timing_fallback_reason.is_none() {
                self.timing_fallback_reason = Some(match ptp_rejected_status {
                    Some(status) => TimingFallbackReason::ReceiverRejectedPtpSetup { status },
                    None => TimingFallbackReason::PrimaryConfigured,
                });
            }
        }

        if !use_ptp && self.remote_timing_port > 0 {
            if let Some(responder) = self.timing_responder.as_ref() {
                let _ = responder
                    .send_hole_punch(SocketAddr::new(self.target_ip, self.remote_timing_port));
            }
        }

        // Connect to receiver's HAP-encrypted eventPort if advertised
        if self.event_port > 0 {
            let event_addr = SocketAddr::new(self.target_ip, self.event_port);
            let secret_clone = self.shared_secret.clone();
            let clock_clone = Arc::clone(&self.clock);
            let stop_clone = Arc::clone(&self.event_stop);

            let handle = thread::Builder::new()
                .name("throwbeam-rtsp-events".to_string())
                .spawn(move || {
                    serve_event_channel(event_addr, &secret_clone, clock_clone, stop_clone);
                })
                .ok();
            self.event_thread = handle;
        }

        Ok(())
    }

    /// Phase 2: Realtime Audio `SETUP` (`type = 96`) with Feature 59 `streamConnections`,
    /// legacy `controlPort` retry, and seamless automatic `48 kHz -> 44.1 kHz` ALAC fallback
    /// if a receiver rejects `48,000 Hz`.
    ///
    /// Even for video-only test-pattern sessions, negotiating `type = 96` provides the unprivileged
    /// receiver `audioControlPort` where PTP `TimeAnnounce` (`0xD7`) datagrams are delivered.
    pub fn setup_audio(&mut self) -> Result<(), CoreError> {
        let mut audio_key = [0u8; 32];
        getrandom::getrandom(&mut audio_key)
            .map_err(|e| CoreError::Crypto(format!("CSPRNG failed for audio shk: {e}")))?;

        let bind_addr = if self.target_ip.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let local_socket = UdpSocket::bind(bind_addr)?;
        let local_ctrl_port = local_socket.local_addr()?.port();

        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);

        let mut attempts = Vec::with_capacity(5);
        attempts.push((self.preferred_audio_format, true, true));
        attempts.push((self.preferred_audio_format, false, true));
        if self.preferred_audio_format != RealtimeAudioFormat::Alac44kHz16BitStereo {
            attempts.push((RealtimeAudioFormat::Alac44kHz16BitStereo, true, true));
            attempts.push((RealtimeAudioFormat::Alac44kHz16BitStereo, false, true));
        }
        // Final minimal fallback omitting `redundantAudio` for quirky third-party TVs/speakers.
        attempts.push((RealtimeAudioFormat::Alac44kHz16BitStereo, false, false));

        let mut negotiated_opt: Option<(RealtimeAudioFormat, bool, RtspResponse, Duration)> = None;
        let mut last_status = 500u16;
        for (attempt_idx, (fmt, use_feature_59, include_redundant_audio)) in
            attempts.into_iter().enumerate()
        {
            if attempt_idx > 0 {
                // Generate a fresh `streamConnectionID` after any non-200 Phase 2 response while
                // keeping the RTSP session URI `rtsp://<host>/<rtsp_session_id>` intact, so no
                // receiver rejects a fallback attempt due to a poisoned failed `streamConnectionID`.
                self.audio_conn_id = next_distinct_positive_u64(self.audio_conn_id)?;
            }
            let body = encode_audio_setup_plist(
                self.audio_conn_id,
                &audio_key,
                local_ctrl_port,
                fmt,
                use_feature_59,
                self.stream_mode.includes_video(),
                include_redundant_audio,
            );
            let tx_inst = std::time::Instant::now();
            let resp = self.client.request(
                "SETUP",
                &uri,
                &[("Content-Type", "application/x-apple-binary-plist")],
                &body,
            )?;
            let rtt = tx_inst.elapsed();
            last_status = resp.status_code;
            if resp.status_code == 200 {
                negotiated_opt = Some((fmt, include_redundant_audio, resp, rtt));
                break;
            }
        }

        let Some((negotiated_format, redundant_audio, resp, rtt)) = negotiated_opt else {
            return Err(CoreError::RtspStatus {
                status: last_status,
                message: describe_rtsp_failure("Phase 2 Audio SETUP", last_status),
            });
        };

        if self.negotiated_protocol_ptp {
            self.clock.observe_rtsp_headers(&resp.headers, Some(rtt));
        }

        let parsed = parse_bplist(&resp.body)?;
        let (data_port, control_port) = extract_audio_ports_from_bplist(&parsed)?;
        let arrival_to_render_latency_ms = extract_arrival_to_render_latency_ms(&parsed);

        self.audio_params = Some(AudioSessionParams {
            data_port,
            control_port,
            local_control_port: local_ctrl_port,
            audio_key,
            audio_format: negotiated_format,
            redundant_audio,
            arrival_to_render_latency_ms,
            local_control_socket: Some(local_socket),
        });
        Ok(())
    }

    /// Phase 3: Screen Mirroring Video `SETUP` (`type = 110`).
    ///
    /// Can be re-invoked with a fresh `videoConnID` if probing an alternate video cipher mode.
    pub fn setup_video(&mut self) -> Result<VideoSessionParams, CoreError> {
        if self.video_params.is_some() {
            self.video_conn_id = random_positive_u64()?;
        }

        let mut session_key = [0u8; 32];
        if self.shared_secret.len() >= 32 {
            session_key.copy_from_slice(&self.shared_secret[..32]);
        } else {
            getrandom::getrandom(&mut session_key)
                .map_err(|e| CoreError::Crypto(format!("CSPRNG failed for video shk: {e}")))?;
        }
        let mut session_iv = [0u8; 16];
        getrandom::getrandom(&mut session_iv)
            .map_err(|e| CoreError::Crypto(format!("CSPRNG failed for video shiv: {e}")))?;

        let mut stream_dict = BTreeMap::new();
        stream_dict.insert("type".to_string(), BplistValue::UInt(110));
        stream_dict.insert(
            "streamConnectionID".to_string(),
            BplistValue::UInt(self.video_conn_id),
        );
        stream_dict.insert("latencyMs".to_string(), BplistValue::UInt(16));
        stream_dict.insert("shk".to_string(), BplistValue::Data(session_key.to_vec()));
        stream_dict.insert("shiv".to_string(), BplistValue::Data(session_iv.to_vec()));

        let ts_names = ["SubSu", "BePxT", "AfPxT", "BefEn", "EmEnc"];
        let ts_items: Vec<BplistValue> = ts_names
            .iter()
            .map(|name| {
                let mut d = BTreeMap::new();
                d.insert("name".to_string(), BplistValue::String((*name).to_string()));
                BplistValue::Dict(d)
            })
            .collect();
        stream_dict.insert("timestampInfo".to_string(), BplistValue::Array(ts_items));

        let mut root = BTreeMap::new();
        root.insert(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(stream_dict)]),
        );

        let body = encode_bplist(&BplistValue::Dict(root));
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.video_conn_id);
        let tx_inst = std::time::Instant::now();
        let resp = self.client.request(
            "SETUP",
            &uri,
            &[("Content-Type", "application/x-apple-binary-plist")],
            &body,
        )?;
        let rtt = tx_inst.elapsed();
        if resp.status_code != 200 {
            return Err(CoreError::RtspStatus {
                status: resp.status_code,
                message: describe_rtsp_failure("Phase 3 Video SETUP", resp.status_code),
            });
        }

        if self.negotiated_protocol_ptp {
            self.clock.observe_rtsp_headers(&resp.headers, Some(rtt));
        }

        let parsed = parse_bplist(&resp.body)?;
        let data_port = extract_video_data_port(&parsed)?;

        let params = VideoSessionParams {
            data_port,
            stream_conn_id: self.video_conn_id,
            session_key,
            session_iv,
        };
        self.video_params = Some(params.clone());
        Ok(params)
    }

    /// Sends `RECORD` (when `!skipRecord`) and dual `SET_PARAMETER` volume calibration.
    pub fn start_streaming(&mut self) -> Result<(), CoreError> {
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);

        if !self.skip_record {
            let rtp_info = format!("seq=1;rtptime={}", self.negotiated_audio_sample_rate());
            let tx_inst = std::time::Instant::now();
            let resp = self.client.request(
                "RECORD",
                &uri,
                &[("Range", "npt=0-"), ("RTP-Info", rtp_info.as_str())],
                &[],
            )?;
            let rtt = tx_inst.elapsed();
            if resp.status_code == 200 {
                if self.negotiated_protocol_ptp {
                    self.clock.observe_rtsp_headers(&resp.headers, Some(rtt));
                }
            } else if matches!(resp.status_code, 405 | 455 | 501) {
                // Quirky third-party TVs/speakers that begin streaming implicitly on SETUP
                // without setting `skipRecord = true` in Phase 1.
                self.skip_record = true;
            } else {
                return Err(CoreError::RtspStatus {
                    status: resp.status_code,
                    message: describe_rtsp_failure("RECORD", resp.status_code),
                });
            }
        }

        // Calibrate volume (double-send volume: 0.000000 per hardware-verified wire spec)
        let vol_body = b"volume: 0.000000\r\n";
        for _ in 0..2 {
            let tx_inst = std::time::Instant::now();
            if let Ok(resp) = self.client.request(
                "SET_PARAMETER",
                &uri,
                &[("Content-Type", "text/parameters")],
                vol_body,
            ) {
                if resp.status_code == 200 && self.negotiated_protocol_ptp {
                    self.clock
                        .observe_rtsp_headers(&resp.headers, Some(tx_inst.elapsed()));
                }
            }
        }

        Ok(())
    }

    /// Transmits periodic `POST /feedback RTSP/1.0` keepalive over the encrypted HAP control channel.
    ///
    /// In `"PTP"` mode, feeds receiver timing headers (`X-Apple-RequestReceivedTimestamp` +
    /// `X-Apple-ProcessingTime`) into [`TimingClock`]'s smooth PI frequency/phase servo, and emits
    /// a non-fatal defense-in-depth `OPTIONS * RTSP/1.0` timing probe every `4.0 s` if the receiver
    /// omits `X-Apple-RequestReceivedTimestamp` on `POST /feedback` (e.g., `tvOS 27.2.1+`).
    pub fn send_feedback(&mut self) -> Result<(), CoreError> {
        let tx_inst = std::time::Instant::now();
        let resp = self.client.request("POST", "/feedback", &[], &[])?;
        let rtt = tx_inst.elapsed();
        if matches!(resp.status_code, 404 | 405 | 501) {
            return Ok(());
        }
        if resp.status_code != 200 {
            return Err(CoreError::RtspStatus {
                status: resp.status_code,
                message: describe_rtsp_failure("POST /feedback", resp.status_code),
            });
        }
        self.feedback_count = self.feedback_count.saturating_add(1);
        if self.negotiated_protocol_ptp {
            let had_ts = self.clock.observe_rtsp_headers(&resp.headers, Some(rtt));
            if !had_ts && self.in_session_options_enabled && self.feedback_count.is_multiple_of(2) {
                let opt_tx = std::time::Instant::now();
                if let Ok(opt_resp) = self.client.request("OPTIONS", "*", &[], &[]) {
                    let opt_rtt = opt_tx.elapsed();
                    if opt_resp.status_code == 200 {
                        self.clock
                            .observe_rtsp_headers(&opt_resp.headers, Some(opt_rtt));
                    } else {
                        self.in_session_options_enabled = false;
                    }
                }
            }
        }
        Ok(())
    }

    /// Executes clean Dual `TEARDOWN` (stream-level `type = 96`/`110` + empty-dict session-level
    /// `TEARDOWN`) so `tvOS` immediately dismisses the mirroring screen and returns home.
    pub fn teardown(&mut self) -> Result<(), CoreError> {
        if self.torn_down {
            return Ok(());
        }
        self.torn_down = true;
        self.event_stop.store(true, Ordering::Release);
        if let Some(mut responder) = self.timing_responder.take() {
            responder.stop();
        }

        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);

        // 1. Stream-level TEARDOWN (omit streamType = 110 in AudioOnly mode)
        let td1_body = encode_stream_teardown_plist(
            self.audio_conn_id,
            self.stream_mode
                .includes_video()
                .then_some(self.video_conn_id),
        );
        let _ = self.client.request(
            "TEARDOWN",
            &uri,
            &[("Content-Type", "application/x-apple-binary-plist")],
            &td1_body,
        );

        // 2. Session-level TEARDOWN (empty binary plist dict {})
        let empty_body = encode_bplist(&BplistValue::Dict(BTreeMap::new()));
        let _ = self.client.request(
            "TEARDOWN",
            &uri,
            &[("Content-Type", "application/x-apple-binary-plist")],
            &empty_body,
        );

        if let Some(handle) = self.event_thread.take() {
            let _ = handle.join();
        }
        Ok(())
    }
}

#[allow(deprecated)]
impl<S> Drop for RtspSessionManager<S> {
    fn drop(&mut self) {
        self.event_stop.store(true, Ordering::Release);
        if let Some(mut responder) = self.timing_responder.take() {
            responder.stop();
        }
        self.shared_secret.zeroize();
    }
}

/// Encodes the Phase 2 Realtime Audio (`type = 96`) `SETUP` binary plist.
///
/// Note on `"asc"`: AirPlay 2's `"asc"` key carries an ISO/IEC 14496-3 MPEG-4 `AudioSpecificConfig`
/// descriptor exclusively for compressed AAC/AAC-ELD streams (`ct = 4` / `ct = 8`). For lossless
/// ALAC (`ct = 2`: `0x100000` `48 kHz` / `0x40000` `44.1 kHz`) and RFC 3551 `L16` LPCM (`ct = 1`:
/// `0x8000` `48 kHz` / `0x800` `44.1 kHz`), `"asc"` MUST be omitted; receivers configure their
/// decoder directly from `audioFormat`, `ct`, `sr`, and `spf = 352`.
fn encode_audio_setup_plist(
    audio_conn_id: u64,
    audio_key: &[u8; 32],
    local_ctrl_port: u16,
    audio_format: RealtimeAudioFormat,
    use_feature_59: bool,
    using_screen: bool,
    include_redundant_audio: bool,
) -> Vec<u8> {
    let mut item = BTreeMap::new();
    item.insert("type".to_string(), BplistValue::UInt(96));
    item.insert(
        "streamConnectionID".to_string(),
        BplistValue::UInt(audio_conn_id),
    );
    item.insert(
        "ct".to_string(),
        BplistValue::UInt(u64::from(audio_format.compression_type())),
    );
    item.insert(
        "spf".to_string(),
        BplistValue::UInt(u64::from(audio_format.samples_per_frame())),
    );
    item.insert(
        "sr".to_string(),
        BplistValue::UInt(u64::from(audio_format.sample_rate())),
    );
    item.insert(
        "audioFormat".to_string(),
        BplistValue::UInt(audio_format.audio_format_mask()),
    );
    item.insert(
        "audioMode".to_string(),
        BplistValue::String("default".to_string()),
    );
    item.insert("usingScreen".to_string(), BplistValue::Bool(using_screen));
    if include_redundant_audio {
        item.insert("redundantAudio".to_string(), BplistValue::UInt(2));
    }
    item.insert("shk".to_string(), BplistValue::Data(audio_key.to_vec()));

    if use_feature_59 {
        item.insert("isMedia".to_string(), BplistValue::Bool(false));
        item.insert(
            "supportsDynamicStreamID".to_string(),
            BplistValue::Bool(true),
        );
        item.insert("latencyMin".to_string(), BplistValue::UInt(0));
        item.insert(
            "latencyMax".to_string(),
            BplistValue::UInt(u64::from(audio_format.latency_max_feature59())),
        );

        let mut rtp_conn = BTreeMap::new();
        rtp_conn.insert(
            "streamConnectionKeyUseStreamEncryptionKey".to_string(),
            BplistValue::Bool(true),
        );
        let mut rtcp_conn = BTreeMap::new();
        rtcp_conn.insert(
            "streamConnectionKeyPort".to_string(),
            BplistValue::UInt(local_ctrl_port as u64),
        );

        let mut stream_conns = BTreeMap::new();
        stream_conns.insert(
            "streamConnectionTypeRTP".to_string(),
            BplistValue::Dict(rtp_conn),
        );
        stream_conns.insert(
            "streamConnectionTypeRTCP".to_string(),
            BplistValue::Dict(rtcp_conn),
        );
        item.insert(
            "streamConnections".to_string(),
            BplistValue::Dict(stream_conns),
        );
    } else {
        item.insert(
            "latencyMin".to_string(),
            BplistValue::UInt(u64::from(audio_format.latency_min_legacy())),
        );
        item.insert(
            "latencyMax".to_string(),
            BplistValue::UInt(u64::from(audio_format.latency_max_legacy())),
        );
        item.insert(
            "controlPort".to_string(),
            BplistValue::UInt(local_ctrl_port as u64),
        );
    }

    let mut root = BTreeMap::new();
    root.insert(
        "streams".to_string(),
        BplistValue::Array(vec![BplistValue::Dict(item)]),
    );
    encode_bplist(&BplistValue::Dict(root))
}

fn parse_optional_port_u16(
    dict: &BTreeMap<String, BplistValue>,
    key: &str,
    context: &str,
) -> Result<Option<u16>, CoreError> {
    match dict.get(key).and_then(BplistValue::as_u64) {
        Some(v) => u16::try_from(v).map(Some).map_err(|_| {
            CoreError::ProtocolParse(format!("{context} '{key}' out of u16 range: {v}"))
        }),
        None => Ok(None),
    }
}

fn extract_audio_ports_from_bplist(plist: &BplistValue) -> Result<(u16, u16), CoreError> {
    let root = plist.as_dict().ok_or_else(|| {
        CoreError::BinaryPlist("Phase 2 Audio SETUP response is not a dictionary".to_string())
    })?;
    let stream_dict = root
        .get("streams")
        .and_then(BplistValue::as_array)
        .and_then(|streams| {
            streams
                .iter()
                .filter_map(BplistValue::as_dict)
                .find(|d| d.get("type").and_then(BplistValue::as_u64) == Some(96))
                .or_else(|| streams.first().and_then(BplistValue::as_dict))
        })
        .unwrap_or(root);

    let mut data_port = parse_optional_port_u16(stream_dict, "dataPort", "Phase 2 Audio SETUP")?
        .or(parse_optional_port_u16(
            stream_dict,
            "serverPort",
            "Phase 2 Audio SETUP",
        )?)
        .or(parse_optional_port_u16(
            stream_dict,
            "audioPort",
            "Phase 2 Audio SETUP",
        )?)
        .unwrap_or(0);
    let mut ctrl_port =
        parse_optional_port_u16(stream_dict, "controlPort", "Phase 2 Audio SETUP")?.unwrap_or(0);

    if let Some(conns) = stream_dict
        .get("streamConnections")
        .and_then(BplistValue::as_dict)
    {
        if data_port == 0 {
            if let Some(rtp) = conns
                .get("streamConnectionTypeRTP")
                .and_then(BplistValue::as_dict)
            {
                if let Some(p) =
                    parse_optional_port_u16(rtp, "streamConnectionKeyPort", "Phase 2 Audio SETUP")?
                {
                    data_port = p;
                }
            }
        }
        if ctrl_port == 0 {
            if let Some(rtcp) = conns
                .get("streamConnectionTypeRTCP")
                .and_then(BplistValue::as_dict)
            {
                if let Some(p) =
                    parse_optional_port_u16(rtcp, "streamConnectionKeyPort", "Phase 2 Audio SETUP")?
                {
                    ctrl_port = p;
                }
            }
        }
    }

    if data_port == 0 {
        if let Some(p) = parse_optional_port_u16(root, "dataPort", "Phase 2 Audio SETUP")? {
            data_port = p;
        }
    }
    if ctrl_port == 0 {
        if let Some(p) = parse_optional_port_u16(root, "controlPort", "Phase 2 Audio SETUP")? {
            ctrl_port = p;
        }
    }

    if data_port == 0 && root.get("streams").is_none() {
        return Err(CoreError::BinaryPlist(
            "Phase 2 Audio SETUP response missing streams array and top-level dataPort".to_string(),
        ));
    }

    Ok((data_port, ctrl_port))
}

/// Extracts the receiver's advertised `arrivalToRenderLatencyMs` from a Phase 2 Audio `SETUP`
/// `200 OK` binary plist (checking `streams[type == 96]`, then `streams[0]`, then root),
/// clamping pathological values to `<= 2000 ms`.
fn extract_arrival_to_render_latency_ms(plist: &BplistValue) -> Option<u32> {
    const MAX_PARSED_ARRIVAL_TO_RENDER_MS: u32 = 2_000;
    let parse_ms = |val: &BplistValue| -> Option<u32> {
        match val {
            BplistValue::UInt(v) => {
                Some((*v).min(u64::from(MAX_PARSED_ARRIVAL_TO_RENDER_MS)) as u32)
            }
            BplistValue::Int(v) if *v >= 0 => {
                Some((*v as u64).min(u64::from(MAX_PARSED_ARRIVAL_TO_RENDER_MS)) as u32)
            }
            BplistValue::Real(f) if f.is_finite() && *f >= 0.0 => {
                Some((f.ceil() as u64).min(u64::from(MAX_PARSED_ARRIVAL_TO_RENDER_MS)) as u32)
            }
            _ => None,
        }
    };
    let root = plist.as_dict()?;
    let stream_dict = root
        .get("streams")
        .and_then(BplistValue::as_array)
        .and_then(|streams| {
            streams
                .iter()
                .filter_map(BplistValue::as_dict)
                .find(|d| d.get("type").and_then(BplistValue::as_u64) == Some(96))
                .or_else(|| streams.first().and_then(BplistValue::as_dict))
        });
    stream_dict
        .and_then(|d| d.get("arrivalToRenderLatencyMs"))
        .and_then(parse_ms)
        .or_else(|| root.get("arrivalToRenderLatencyMs").and_then(parse_ms))
}

fn extract_video_data_port(plist: &BplistValue) -> Result<u16, CoreError> {
    let root = plist.as_dict().ok_or_else(|| {
        CoreError::BinaryPlist("Phase 3 Video SETUP response is not a dictionary".to_string())
    })?;
    let stream_dict = root
        .get("streams")
        .and_then(BplistValue::as_array)
        .and_then(|streams| {
            streams
                .iter()
                .filter_map(BplistValue::as_dict)
                .find(|d| d.get("type").and_then(BplistValue::as_u64) == Some(110))
                .or_else(|| streams.first().and_then(BplistValue::as_dict))
        })
        .unwrap_or(root);

    let mut port =
        parse_optional_port_u16(stream_dict, "dataPort", "Phase 3 Video SETUP")?.unwrap_or(0);
    if port == 0 {
        if let Some(rtp) = stream_dict
            .get("streamConnections")
            .and_then(BplistValue::as_dict)
            .and_then(|c| c.get("streamConnectionTypeRTP"))
            .and_then(BplistValue::as_dict)
        {
            if let Some(p) =
                parse_optional_port_u16(rtp, "streamConnectionKeyPort", "Phase 3 Video SETUP")?
            {
                port = p;
            }
        }
    }
    if port == 0 {
        if let Some(p) = parse_optional_port_u16(root, "dataPort", "Phase 3 Video SETUP")? {
            port = p;
        }
    }
    if port == 0 {
        return Err(CoreError::ProtocolParse(
            "Phase 3 Video SETUP response missing non-zero dataPort".to_string(),
        ));
    }
    Ok(port)
}

fn random_positive_u64() -> Result<u64, CoreError> {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b)
        .map_err(|e| CoreError::Crypto(format!("CSPRNG failed for streamConnectionID: {e}")))?;
    let v = u64::from_be_bytes(b) & 0x7FFF_FFFF_FFFF_FFFF;
    Ok(if v == 0 { 1 } else { v })
}

fn next_distinct_positive_u64(prev: u64) -> Result<u64, CoreError> {
    let mut next = random_positive_u64()?;
    if next == prev {
        next = (prev.wrapping_add(1)) & 0x7FFF_FFFF_FFFF_FFFF;
        if next == 0 {
            next = 1;
        }
    }
    Ok(next)
}

/// Validates an inbound RTSP event `CSeq` header value before echoing it in `RTSP/1.0 200 OK`.
///
/// Requires `1..=10` ASCII digits (defaulting to `"1"` only when the header is absent) so
/// CR/LF response splitting or arbitrary header injection is impossible.
fn validate_event_cseq(raw: Option<&str>) -> Result<String, CoreError> {
    match raw {
        None => Ok("1".to_string()),
        Some(v) => {
            let trimmed = v.trim();
            if trimmed.is_empty()
                || trimmed.len() > 10
                || !trimmed.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(CoreError::ProtocolParse(
                    "invalid RTSP EventTcp CSeq header value (expected 1..=10 ASCII digits)"
                        .to_string(),
                ));
            }
            Ok(trimmed.to_string())
        }
    }
}

/// Connects to the receiver's `eventPort`, unconditionally wraps with HAP `Events-Salt`
/// encryption (requiring `shared_secret.len() >= 32` — never falling back to plaintext),
/// updates `TimingClock::timeline_id` on `updateTimingPeerInfo`, and replies `RTSP/1.0 200 OK`.
fn serve_event_channel(
    event_addr: SocketAddr,
    shared_secret: &[u8],
    clock: Arc<TimingClock>,
    stop_flag: Arc<AtomicBool>,
) {
    if shared_secret.len() < 32 {
        return;
    }
    let Ok(raw) = TcpStream::connect_timeout(&event_addr, Duration::from_secs(3)) else {
        return;
    };
    let _ = raw.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = raw.set_write_timeout(Some(Duration::from_secs(2)));

    if let Ok(mut hap) = HapStream::from_event_secret(raw, shared_secret) {
        run_event_read_loop(&mut hap, &clock, &stop_flag);
    }
}

const MAX_EVENT_PARTIAL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_EVENT_DECODER_BUFFER: usize = MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES + 4;

fn run_event_read_loop<S: Read + Write>(
    stream: &mut S,
    clock: &Arc<TimingClock>,
    stop_flag: &Arc<AtomicBool>,
) {
    let mut decoder = HttpByteDecoder::new();
    let mut chunk = [0u8; 4096];
    let mut partial_deadline: Option<Instant> = None;

    while !stop_flag.load(Ordering::Acquire) {
        if let Some(dl) = partial_deadline {
            if Instant::now() >= dl {
                return;
            }
        }

        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                if decoder.remaining().len().saturating_add(n) > MAX_EVENT_DECODER_BUFFER {
                    return;
                }
                decoder.feed(&chunk[..n]);
                if partial_deadline.is_none() {
                    partial_deadline = Some(Instant::now() + MAX_EVENT_PARTIAL_TIMEOUT);
                }

                loop {
                    let msg = match decoder.next_message() {
                        Ok(Some(msg)) => msg,
                        Ok(None) => break,
                        Err(_) => return,
                    };

                    let Ok(cseq) = validate_event_cseq(msg.header("cseq")) else {
                        return;
                    };

                    if !msg.body.is_empty() && !clock.is_sender_master() {
                        if let Ok(plist) = parse_bplist(&msg.body) {
                            if let Some(root) = plist.as_dict() {
                                if root.get("type").and_then(BplistValue::as_str)
                                    == Some("updateTimingPeerInfo")
                                {
                                    let cid = root
                                        .get("value")
                                        .and_then(BplistValue::as_dict)
                                        .and_then(|val| val.get("ClockID"))
                                        .and_then(BplistValue::as_u64)
                                        .or_else(|| {
                                            root.get("ClockID").and_then(BplistValue::as_u64)
                                        });
                                    if let Some(clock_id) = cid {
                                        if clock_id != 0 {
                                            clock.set_timeline_id(clock_id);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let reply = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nServer: AirTunes/320.20\r\nContent-Length: 0\r\n\r\n"
                    );
                    if stream.write_all(reply.as_bytes()).is_err() {
                        return;
                    }
                    let _ = stream.flush();
                }

                if decoder.remaining().is_empty() {
                    partial_deadline = None;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => return,
        }
    }
}

// ============================================================================
// Pure sans-I/O Multi-Phase RTSP Signaling Machine
// ============================================================================

/// Socketless Phase 2 Realtime Audio (`type = 96`) stream parameters negotiated by [`RtspSignalingMachine`].
#[derive(Clone, PartialEq, Eq)]
pub struct SansIoAudioParams {
    pub data_port: u16,
    pub control_port: u16,
    pub local_control_port: u16,
    pub audio_key: [u8; 32],
    pub audio_format: RealtimeAudioFormat,
    pub redundant_audio: bool,
    /// Receiver-advertised hardware audio pipeline latency (`arrivalToRenderLatencyMs`) from
    /// Phase 2 Audio `SETUP` `200 OK`, if present (`None` when omitted).
    pub arrival_to_render_latency_ms: Option<u32>,
}

impl fmt::Debug for SansIoAudioParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SansIoAudioParams")
            .field("data_port", &self.data_port)
            .field("control_port", &self.control_port)
            .field("local_control_port", &self.local_control_port)
            .field("audio_key", &"[REDACTED]")
            .field("audio_format", &self.audio_format)
            .field("redundant_audio", &self.redundant_audio)
            .field(
                "arrival_to_render_latency_ms",
                &self.arrival_to_render_latency_ms,
            )
            .finish()
    }
}

impl Drop for SansIoAudioParams {
    fn drop(&mut self) {
        self.audio_key.zeroize();
    }
}

/// Phase state of [`RtspSignalingMachine`].
#[derive(Clone, PartialEq, Eq)]
pub enum RtspSignalingState {
    Init,
    OptionsSent,
    WaitingTimingUdpBind {
        is_fallback: bool,
    },
    SetupControlSent {
        protocol_ptp: bool,
    },
    WaitingAudioControlUdpBind,
    SetupAudioSent {
        audio_format: RealtimeAudioFormat,
        used_feature_59: bool,
        local_ctrl_port: u16,
        audio_key: [u8; 32],
    },
    SetupVideoSent {
        is_cipher_reprobe: bool,
    },
    RecordSent,
    SetParamVol1Sent,
    SetParamVol2Sent,
    Streaming {
        next_feedback_ns: TimestampNs,
    },
    TeardownStreamsSent,
    TeardownSessionSent,
    Closed,
}

impl fmt::Debug for RtspSignalingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Init => f.write_str("Init"),
            Self::OptionsSent => f.write_str("OptionsSent"),
            Self::WaitingTimingUdpBind { is_fallback } => f
                .debug_struct("WaitingTimingUdpBind")
                .field("is_fallback", is_fallback)
                .finish(),
            Self::SetupControlSent { protocol_ptp } => f
                .debug_struct("SetupControlSent")
                .field("protocol_ptp", protocol_ptp)
                .finish(),
            Self::WaitingAudioControlUdpBind => f.write_str("WaitingAudioControlUdpBind"),
            Self::SetupAudioSent {
                audio_format,
                used_feature_59,
                local_ctrl_port,
                ..
            } => f
                .debug_struct("SetupAudioSent")
                .field("audio_format", audio_format)
                .field("used_feature_59", used_feature_59)
                .field("local_ctrl_port", local_ctrl_port)
                .field("audio_key", &"[REDACTED]")
                .finish(),
            Self::SetupVideoSent { is_cipher_reprobe } => f
                .debug_struct("SetupVideoSent")
                .field("is_cipher_reprobe", is_cipher_reprobe)
                .finish(),
            Self::RecordSent => f.write_str("RecordSent"),
            Self::SetParamVol1Sent => f.write_str("SetParamVol1Sent"),
            Self::SetParamVol2Sent => f.write_str("SetParamVol2Sent"),
            Self::Streaming { next_feedback_ns } => f
                .debug_struct("Streaming")
                .field("next_feedback_ns", next_feedback_ns)
                .finish(),
            Self::TeardownStreamsSent => f.write_str("TeardownStreamsSent"),
            Self::TeardownSessionSent => f.write_str("TeardownSessionSent"),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingRtspKind {
    Standard,
    Feedback,
    InSessionOptionsProbe,
    VolumeControl,
    Metadata,
}

/// Pure `sans-I/O` AirPlay 2 multi-phase RTSP signaling state machine over HAP-encrypted
/// `ControlTcp` and `EventTcp` channels.
pub struct RtspSignalingMachine {
    hap_control: HapCodec,
    http_control: HttpByteDecoder,
    hap_event: HapCodec,
    http_event: HttpByteDecoder,
    cseq: u32,
    dacp_id: String,
    active_remote: String,
    device_id: String,
    session_uuid: String,
    target_host_port: String,
    shared_secret: Vec<u8>,
    supports_ptp: bool,
    timing_preference: TimingProtocolPreference,
    local_timing_port: u16,
    remote_timing_port: u16,
    phase1_fallback_attempted: bool,
    initial_options_obs: Option<(BTreeMap<String, String>, Option<TimestampNs>, TimestampNs)>,
    local_ipv4: Option<[u8; 4]>,
    rtsp_session_id: u64,
    audio_conn_id: u64,
    video_conn_id: u64,
    clock: Arc<TimingClock>,
    stream_mode: SessionStreamMode,
    handshake_step_timeout_ns: TimestampNs,
    event_port: u16,
    skip_record: bool,
    negotiated_protocol_ptp: bool,
    timing_protocol_negotiated: Option<TimingProtocol>,
    timing_fallback_reason: Option<TimingFallbackReason>,
    ptp_clock_list_empty: bool,
    preferred_audio_format: RealtimeAudioFormat,
    audio_setup_omitted_redundant: bool,
    audio_params: Option<SansIoAudioParams>,
    video_params: Option<VideoSessionParams>,
    current_volume_db: f32,
    state: RtspSignalingState,
    out_queue: VecDeque<ProtocolOutput>,
    updated_clock_id: Option<u64>,
    signaling_ready_notified: bool,
    feedback_count: u64,
    next_options_probe_ns: Option<TimestampNs>,
    in_session_options_enabled: bool,
    options_probe_count: u64,
    ntp_timing_responses_sent: u64,
    ntp_resp_window_start_ns: Option<TimestampNs>,
    ntp_resp_in_window: u32,
    keep_alive_send_stats_as_body: bool,
    feedback_video_frames: u64,
    feedback_audio_packets: u64,
    last_now_ns: Option<TimestampNs>,
    step_deadline_ns: Option<TimestampNs>,
    pending_req_tx: VecDeque<(u32, Option<TimestampNs>, PendingRtspKind)>,
}

impl Drop for RtspSignalingMachine {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
        if let RtspSignalingState::SetupAudioSent { audio_key, .. } = &mut self.state {
            audio_key.zeroize();
        }
    }
}

impl RtspSignalingMachine {
    /// Creates a new `RtspSignalingMachine` using the derived HAP control keys and shared secret.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        hap_control: HapCodec,
        shared_secret: Vec<u8>,
        device_id: impl Into<String>,
        target_host_port: impl Into<String>,
        supports_ptp: bool,
        local_ipv4: Option<[u8; 4]>,
        clock: Arc<TimingClock>,
        rng: &mut dyn RngSource,
    ) -> Result<Self, CoreError> {
        if shared_secret.len() < 32 {
            return Err(CoreError::Crypto(format!(
                "RTSP signaling shared_secret too short: {} bytes (minimum 32)",
                shared_secret.len()
            )));
        }

        let mut dacp_bytes = [0u8; 8];
        rng.fill_bytes(&mut dacp_bytes)?;
        let dacp_id = encode_hex(&dacp_bytes).to_ascii_uppercase();

        let mut rem_bytes = [0u8; 4];
        rng.fill_bytes(&mut rem_bytes)?;
        let rem_num = 100_000_000u32 + (u32::from_be_bytes(rem_bytes) % 900_000_000u32);

        let initial_audio_id = random_positive_u64_with_rng(rng)?;
        let video_conn_id = random_positive_u64_with_rng(rng)?;
        let session_uuid = generate_uuid_v4_with_rng(rng)?;

        let hap_event = HapCodec::from_event_secret(&shared_secret)?;

        let timing_preference = if supports_ptp {
            TimingProtocolPreference::PtpWithNtpFallback
        } else {
            TimingProtocolPreference::NtpOnly
        };
        clock.set_sender_master(!supports_ptp);

        Ok(Self {
            hap_control,
            http_control: HttpByteDecoder::new(),
            hap_event,
            http_event: HttpByteDecoder::new(),
            cseq: 0,
            dacp_id,
            active_remote: rem_num.to_string(),
            device_id: device_id.into(),
            session_uuid,
            target_host_port: target_host_port.into(),
            shared_secret,
            supports_ptp,
            timing_preference,
            local_timing_port: 0,
            remote_timing_port: 0,
            phase1_fallback_attempted: false,
            initial_options_obs: None,
            local_ipv4,
            rtsp_session_id: initial_audio_id,
            audio_conn_id: initial_audio_id,
            video_conn_id,
            clock,
            stream_mode: SessionStreamMode::VideoAndAudio,
            handshake_step_timeout_ns: RTSP_HANDSHAKE_STEP_TIMEOUT_NS,
            event_port: 0,
            skip_record: false,
            negotiated_protocol_ptp: supports_ptp,
            timing_protocol_negotiated: None,
            timing_fallback_reason: None,
            ptp_clock_list_empty: false,
            preferred_audio_format: RealtimeAudioFormat::Alac44kHz16BitStereo,
            audio_setup_omitted_redundant: false,
            audio_params: None,
            video_params: None,
            current_volume_db: AIRPLAY_VOLUME_MAX_DB,
            state: RtspSignalingState::Init,
            out_queue: VecDeque::new(),
            updated_clock_id: None,
            signaling_ready_notified: false,
            feedback_count: 0,
            next_options_probe_ns: None,
            in_session_options_enabled: true,
            options_probe_count: 0,
            ntp_timing_responses_sent: 0,
            ntp_resp_window_start_ns: None,
            ntp_resp_in_window: 0,
            keep_alive_send_stats_as_body: false,
            feedback_video_frames: 0,
            feedback_audio_packets: 0,
            last_now_ns: None,
            step_deadline_ns: None,
            pending_req_tx: VecDeque::with_capacity(8),
        })
    }

    /// Configures the Phase 1 Control `SETUP` timing protocol preference (`"NTP"` primary with
    /// dedicated `ChannelId::TimingUdp` `"timingPort"` bind and automatic `"PTP"` fallback).
    pub fn set_timing_preference(&mut self, pref: TimingProtocolPreference) {
        self.timing_preference = pref;
        let initial_ptp = self.initial_use_ptp();
        self.negotiated_protocol_ptp = initial_ptp;
        self.clock.set_sender_master(!initial_ptp);
    }

    /// Configures whether this signaling machine negotiates `VideoAndAudio` or `AudioOnly`
    /// (`streamType = 96` only, skipping Phase 3 `streamType = 110`).
    pub fn set_stream_mode(&mut self, mode: SessionStreamMode) {
        self.stream_mode = mode;
    }

    /// Returns the configured [`SessionStreamMode`].
    pub fn stream_mode(&self) -> SessionStreamMode {
        self.stream_mode
    }

    /// Sets the per-step RTSP handshake timeout (clamped to `>= 1.0 s`).
    pub fn set_handshake_step_timeout_ns(&mut self, timeout_ns: TimestampNs) {
        self.handshake_step_timeout_ns = timeout_ns.max(1_000_000_000);
    }

    /// Returns the configured per-step RTSP handshake timeout in nanoseconds.
    pub fn handshake_step_timeout_ns(&self) -> TimestampNs {
        self.handshake_step_timeout_ns
    }

    /// Returns the negotiated active [`TimingProtocol`] once Phase 1 Control `SETUP` completes.
    pub fn active_timing_protocol(&self) -> Option<TimingProtocol> {
        self.timing_protocol_negotiated
    }

    /// Returns the diagnostic [`TimingFallbackReason`] if NTP was selected or fallen back to.
    pub fn timing_fallback_reason(&self) -> Option<TimingFallbackReason> {
        self.timing_fallback_reason
    }

    /// Sets a diagnostic [`TimingFallbackReason`] (e.g., `ReceiverLacksPtp` or `LocalPtpSyncFailed`).
    pub fn set_timing_fallback_reason(&mut self, reason: Option<TimingFallbackReason>) {
        self.timing_fallback_reason = reason;
    }

    /// Switches signaling state to NTP fallback after a local PTP bind/sync failure and binds
    /// `ChannelId::TimingUdp` if not already bound.
    pub fn mark_local_ptp_fallback_to_ntp(&mut self) {
        self.negotiated_protocol_ptp = false;
        self.timing_protocol_negotiated = Some(TimingProtocol::Ntp);
        self.timing_fallback_reason = Some(TimingFallbackReason::LocalPtpSyncFailed);
        self.next_options_probe_ns = None;
        self.clock.set_sender_master(true);
        if self.local_timing_port == 0 {
            self.out_queue.push_back(ProtocolOutput::BindUdp {
                channel: ChannelId::TimingUdp,
            });
        }
    }

    /// Returns the most recently requested volume level in AirPlay decibels (`[-144.0, 0.0]`).
    pub fn volume_db(&self) -> f32 {
        self.current_volume_db
    }

    /// Queues a live `SET_PARAMETER` `volume: <dB>\r\n` update on the encrypted HAP control channel.
    pub fn set_volume_db(&mut self, volume_db: f32) -> Result<(), CoreError> {
        if !self.is_streaming() {
            return Err(CoreError::Unsupported(
                "cannot adjust volume before AirPlay 2 session reaches Streaming state".to_string(),
            ));
        }
        let clamped = clamp_airplay_volume_db(volume_db);
        self.current_volume_db = clamped;
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        let body = format!("volume: {clamped:.6}\r\n");
        self.send_rtsp_request_with_kind(
            "SET_PARAMETER",
            &uri,
            &[("Content-Type", "text/parameters")],
            body.as_bytes(),
            PendingRtspKind::VolumeControl,
        )
    }

    /// Queues a non-blocking encrypted `SET_PARAMETER` carrying DMAP/DAAP Now-Playing track
    /// metadata (`Content-Type: application/x-dmap-tagged`, `RTP-Info: rtptime=<u32>`).
    ///
    /// Non-200 replies on receivers that ignore Now-Playing metadata are tolerated without
    /// terminating the active stream.
    pub fn set_dmap_metadata(
        &mut self,
        metadata: &NowPlayingMetadata,
        rtp_time: u32,
    ) -> Result<(), CoreError> {
        if !self.is_streaming() {
            return Err(CoreError::Unsupported(
                "cannot send DMAP metadata before AirPlay 2 session reaches Streaming state"
                    .to_string(),
            ));
        }
        let body = encode_dmap_listing(metadata);
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        let rtp_info = format!("rtptime={rtp_time}");
        self.send_rtsp_request_with_kind(
            "SET_PARAMETER",
            &uri,
            &[
                ("Content-Type", MIME_DMAP_TAGGED),
                ("RTP-Info", rtp_info.as_str()),
            ],
            &body,
            PendingRtspKind::Metadata,
        )
    }

    /// Queues a non-blocking encrypted `SET_PARAMETER` carrying PNG or JPEG album artwork
    /// (`Content-Type: image/png` or `image/jpeg`, `RTP-Info: rtptime=<u32>`).
    ///
    /// Non-200 replies on receivers that ignore album artwork are tolerated without terminating
    /// the active stream.
    pub fn set_artwork(
        &mut self,
        mime_type: &str,
        image_bytes: &[u8],
        rtp_time: u32,
    ) -> Result<(), CoreError> {
        if !self.is_streaming() {
            return Err(CoreError::Unsupported(
                "cannot send album artwork before AirPlay 2 session reaches Streaming state"
                    .to_string(),
            ));
        }
        let canonical_mime = validate_artwork_payload(mime_type, image_bytes)?;
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        let rtp_info = format!("rtptime={rtp_time}");
        self.send_rtsp_request_with_kind(
            "SET_PARAMETER",
            &uri,
            &[
                ("Content-Type", canonical_mime),
                ("RTP-Info", rtp_info.as_str()),
            ],
            image_bytes,
            PendingRtspKind::Metadata,
        )
    }

    /// Queues a non-blocking encrypted `SET_PARAMETER` carrying track playback progress
    /// (`Content-Type: text/parameters`, `RTP-Info: rtptime=<u32>`, body `"progress: start/curr/end\r\n"`).
    ///
    /// Non-200 replies on receivers that ignore progress updates are tolerated without terminating
    /// the active stream.
    pub fn set_progress(
        &mut self,
        progress: PlaybackProgress,
        rtp_time: u32,
    ) -> Result<(), CoreError> {
        if !self.is_streaming() {
            return Err(CoreError::Unsupported(
                "cannot send playback progress before AirPlay 2 session reaches Streaming state"
                    .to_string(),
            ));
        }
        let body = progress.format_parameter();
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        let rtp_info = format!("rtptime={rtp_time}");
        self.send_rtsp_request_with_kind(
            "SET_PARAMETER",
            &uri,
            &[
                ("Content-Type", MIME_TEXT_PARAMETERS),
                ("RTP-Info", rtp_info.as_str()),
            ],
            body.as_bytes(),
            PendingRtspKind::Metadata,
        )
    }

    /// Takes a one-shot notification when signaling first reaches `Streaming` (audio-only or
    /// video+audio) or when a cipher-reprobe Phase 3 Video `SETUP` completes.
    pub fn take_signaling_ready(&mut self) -> bool {
        self.take_video_setup_ready()
    }

    /// Returns the configured [`TimingProtocolPreference`].
    pub fn timing_preference(&self) -> TimingProtocolPreference {
        self.timing_preference
    }

    /// Returns the bound local `"timingPort"` on `ChannelId::TimingUdp` (`0` in `"PTP"` mode).
    pub fn local_timing_port(&self) -> u16 {
        self.local_timing_port
    }

    /// Returns the receiver's advertised UDP `"timingPort"` from Phase 1 Control `SETUP` `200 OK`
    /// (`0` if omitted or in `"PTP"` mode).
    pub fn remote_timing_port(&self) -> u16 {
        self.remote_timing_port
    }

    /// Returns the number of in-session `OPTIONS *` clock-discipline probes sent during `Streaming`.
    pub fn options_probe_count(&self) -> u64 {
        self.options_probe_count
    }

    /// Returns whether defense-in-depth in-session `OPTIONS *` timing probes remain enabled.
    pub fn in_session_options_enabled(&self) -> bool {
        self.in_session_options_enabled
    }

    /// Returns the number of `32`-byte `0xD3` NTP timing responses emitted on `ChannelId::TimingUdp`.
    pub fn ntp_timing_responses_sent(&self) -> u64 {
        self.ntp_timing_responses_sent
    }

    #[inline]
    fn initial_use_ptp(&self) -> bool {
        match self.timing_preference {
            TimingProtocolPreference::NtpWithPtpFallback | TimingProtocolPreference::NtpOnly => {
                false
            }
            TimingProtocolPreference::PtpWithNtpFallback => self.supports_ptp,
            TimingProtocolPreference::PtpOnly => true,
        }
    }

    /// Configures whether periodic `POST /feedback` heartbeats attach a binary-plist stats body
    /// (required when the receiver advertises `keepAliveSendStatsAsBody = true`, e.g., `tvOS 27.2`).
    pub fn set_keep_alive_send_stats_as_body(&mut self, enabled: bool) {
        self.keep_alive_send_stats_as_body = enabled;
    }

    /// Configures the preferred lossless `streamType = 96` audio format (`48 kHz` ALAC `0x100000`,
    /// `48 kHz` LPCM `0x8000`, or `44.1 kHz` ALAC `0x40000`). If the receiver returns non-`200` on
    /// Phase 2 `SETUP` at `48 kHz`, `RtspSignalingMachine` automatically falls back to `44.1 kHz` ALAC.
    pub fn set_preferred_audio_format(&mut self, format: RealtimeAudioFormat) {
        self.preferred_audio_format = format;
    }

    /// Returns the negotiated (or pre-negotiation preferred) `streamType = 96` audio format.
    pub fn negotiated_audio_codec(&self) -> RealtimeAudioFormat {
        self.audio_params
            .as_ref()
            .map_or(self.preferred_audio_format, |a| a.audio_format)
    }

    /// Returns the negotiated (or pre-negotiation preferred) `streamType = 96` sample rate.
    pub fn negotiated_audio_sample_rate(&self) -> u32 {
        self.negotiated_audio_codec().sample_rate()
    }

    /// Updates stream counters included in binary-plist `POST /feedback` bodies.
    pub fn update_feedback_stats(&mut self, video_frames: u64, audio_packets: u64) {
        self.feedback_video_frames = video_frames;
        self.feedback_audio_packets = audio_packets;
    }

    pub fn state(&self) -> &RtspSignalingState {
        &self.state
    }

    pub fn is_streaming(&self) -> bool {
        matches!(self.state, RtspSignalingState::Streaming { .. })
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state, RtspSignalingState::Closed)
    }

    pub fn clock(&self) -> Arc<TimingClock> {
        Arc::clone(&self.clock)
    }

    pub fn event_port(&self) -> u16 {
        self.event_port
    }

    pub fn skip_record(&self) -> bool {
        self.skip_record
    }

    pub fn audio_params(&self) -> Option<&SansIoAudioParams> {
        self.audio_params.as_ref()
    }

    pub fn video_params(&self) -> Option<&VideoSessionParams> {
        self.video_params.as_ref()
    }

    pub fn feedback_count(&self) -> u64 {
        self.feedback_count
    }

    /// Returns `(negotiated_protocol_ptp, clock_id, ptp_clock_list_empty)` from Phase 1 Control `SETUP`.
    pub fn ptp_negotiation_info(&self) -> (bool, u64, bool) {
        (
            self.negotiated_protocol_ptp,
            self.clock.timeline_id(),
            self.ptp_clock_list_empty,
        )
    }

    /// Takes any new `ClockID` received asynchronously on `EventTcp` via `updateTimingPeerInfo`.
    pub fn take_updated_clock_id(&mut self) -> Option<u64> {
        self.updated_clock_id.take()
    }

    /// Takes a one-shot notification when Phase 1-3 + `RECORD` + `SET_PARAMETER` first reach `Streaming`,
    /// or when a cipher-reprobe Phase 3 Video `SETUP` completes.
    pub fn take_video_setup_ready(&mut self) -> bool {
        if self.signaling_ready_notified {
            self.signaling_ready_notified = false;
            true
        } else {
            false
        }
    }

    /// Updates the local IPv4 address advertised in Phase 1 `timingPeerInfo.Addresses`.
    pub fn set_local_ipv4(&mut self, local_ipv4: Option<[u8; 4]>) {
        self.local_ipv4 = local_ipv4;
    }

    #[inline]
    fn record_now_ns(&mut self, now_ns: TimestampNs) {
        self.last_now_ns = Some(self.last_now_ns.map_or(now_ns, |prev| prev.max(now_ns)));
    }

    #[inline]
    fn is_awaiting_handshake_response(&self) -> bool {
        matches!(
            self.state,
            RtspSignalingState::OptionsSent
                | RtspSignalingState::SetupControlSent { .. }
                | RtspSignalingState::SetupAudioSent { .. }
                | RtspSignalingState::SetupVideoSent { .. }
                | RtspSignalingState::RecordSent
                | RtspSignalingState::SetParamVol1Sent
                | RtspSignalingState::SetParamVol2Sent
        )
    }

    #[inline]
    fn arm_handshake_deadline(&mut self) {
        self.step_deadline_ns = self
            .last_now_ns
            .map(|t| t.saturating_add(self.handshake_step_timeout_ns));
    }

    #[inline]
    fn arm_handshake_deadline_at(&mut self, now_ns: TimestampNs) {
        self.record_now_ns(now_ns);
        self.arm_handshake_deadline();
    }

    #[inline]
    fn clear_handshake_deadline(&mut self) {
        self.step_deadline_ns = None;
    }

    /// Advances the recorded monotonic timestamp before calling direct signaling methods
    /// (such as [`Self::request_video_reprobe`] or [`Self::start_teardown`]).
    pub fn advance_now_ns(&mut self, now_ns: TimestampNs) {
        self.record_now_ns(now_ns);
        if self.is_awaiting_handshake_response() && self.step_deadline_ns.is_none() {
            self.arm_handshake_deadline();
        }
    }

    /// Feeds trailing HAP-encrypted bytes left over after Pair-Verify V4 or Pair-Setup M4.
    pub fn feed_initial_control_ciphertext(
        &mut self,
        now_ns: TimestampNs,
        bytes: &[u8],
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        self.record_now_ns(now_ns);
        if !bytes.is_empty() {
            self.on_control_tcp_bytes(now_ns, bytes, rng)?;
        }
        Ok(())
    }

    /// Records `now_ns` and starts the RTSP signaling state sequence by emitting encrypted
    /// `OPTIONS * RTSP/1.0` (`CSeq: 1`) with an accurate request transmit timestamp.
    pub fn start_at(&mut self, now_ns: TimestampNs) -> Result<(), CoreError> {
        self.record_now_ns(now_ns);
        self.start()
    }

    /// Starts the RTSP signaling state sequence by emitting encrypted `OPTIONS * RTSP/1.0`.
    pub fn start(&mut self) -> Result<(), CoreError> {
        if self.state != RtspSignalingState::Init {
            return Ok(());
        }
        self.send_rtsp_request("OPTIONS", "*", &[], &[])?;
        self.state = RtspSignalingState::OptionsSent;
        self.arm_handshake_deadline();
        Ok(())
    }

    /// Requests a fresh Phase 3 Video `SETUP` (`type = 110`) with a new `videoConnID` after a
    /// rejected video cipher probe closes `VideoTcp`.
    pub fn request_video_reprobe(&mut self, rng: &mut dyn RngSource) -> Result<(), CoreError> {
        self.video_conn_id = random_positive_u64_with_rng(rng)?;
        self.send_video_setup(rng)?;
        self.state = RtspSignalingState::SetupVideoSent {
            is_cipher_reprobe: true,
        };
        self.arm_handshake_deadline();
        Ok(())
    }

    /// Initiates graceful Dual `TEARDOWN` (stream-level `type = 96/110` followed by session-level `{}`).
    pub fn start_teardown(&mut self) -> Result<(), CoreError> {
        if matches!(
            self.state,
            RtspSignalingState::TeardownStreamsSent
                | RtspSignalingState::TeardownSessionSent
                | RtspSignalingState::Closed
        ) {
            return Ok(());
        }
        self.next_options_probe_ns = None;
        self.clear_handshake_deadline();
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        let td1_body = encode_stream_teardown_plist(
            self.audio_conn_id,
            self.stream_mode
                .includes_video()
                .then_some(self.video_conn_id),
        );
        self.send_rtsp_request(
            "TEARDOWN",
            &uri,
            &[("Content-Type", "application/x-apple-binary-plist")],
            &td1_body,
        )?;
        self.state = RtspSignalingState::TeardownStreamsSent;
        Ok(())
    }

    fn send_rtsp_request(
        &mut self,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<(), CoreError> {
        self.send_rtsp_request_with_kind(
            method,
            uri,
            extra_headers,
            body,
            PendingRtspKind::Standard,
        )
    }

    fn send_rtsp_request_with_kind(
        &mut self,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
        kind: PendingRtspKind,
    ) -> Result<(), CoreError> {
        self.cseq = self.cseq.wrapping_add(1);
        if self.pending_req_tx.len() >= 16 {
            self.pending_req_tx.pop_front();
        }
        self.pending_req_tx
            .push_back((self.cseq, self.last_now_ns, kind));
        let mut raw = format!(
            "{method} {uri} RTSP/1.0\r\n\
             CSeq: {}\r\n\
             User-Agent: AirPlay/320.20\r\n\
             Client-Instance: {}\r\n\
             DACP-ID: {}\r\n\
             Active-Remote: {}\r\n",
            self.cseq, self.dacp_id, self.dacp_id, self.active_remote
        );

        let mut has_content_len = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-length") {
                has_content_len = true;
            }
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_content_len && !body.is_empty() {
            raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        raw.push_str("\r\n");

        let mut plain = Vec::with_capacity(raw.len() + body.len());
        plain.extend_from_slice(raw.as_bytes());
        plain.extend_from_slice(body);

        let encrypted = self.hap_control.encrypt_bytes(&plain)?;
        self.out_queue.push_back(ProtocolOutput::SendTcp {
            channel: ChannelId::ControlTcp,
            bytes: encrypted,
        });
        Ok(())
    }

    fn send_control_setup(&mut self, use_ptp: bool) -> Result<(), CoreError> {
        let timing_port = if use_ptp { 0 } else { self.local_timing_port };
        let body = encode_control_setup_plist(
            &self.device_id,
            &self.session_uuid,
            self.local_ipv4,
            use_ptp,
            timing_port,
            self.stream_mode.includes_video(),
        );
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        self.send_rtsp_request(
            "SETUP",
            &uri,
            &[("Content-Type", "application/x-apple-binary-plist")],
            &body,
        )
    }

    fn send_audio_setup(
        &mut self,
        audio_key: &[u8; 32],
        local_ctrl_port: u16,
        audio_format: RealtimeAudioFormat,
        use_feature_59: bool,
        include_redundant_audio: bool,
    ) -> Result<(), CoreError> {
        let body = encode_audio_setup_plist(
            self.audio_conn_id,
            audio_key,
            local_ctrl_port,
            audio_format,
            use_feature_59,
            self.stream_mode.includes_video(),
            include_redundant_audio,
        );
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        self.send_rtsp_request(
            "SETUP",
            &uri,
            &[("Content-Type", "application/x-apple-binary-plist")],
            &body,
        )
    }

    fn send_video_setup(&mut self, rng: &mut dyn RngSource) -> Result<(), CoreError> {
        let mut session_key = [0u8; 32];
        if self.shared_secret.len() >= 32 {
            session_key.copy_from_slice(&self.shared_secret[..32]);
        } else {
            rng.fill_bytes(&mut session_key)?;
        }
        let mut session_iv = [0u8; 16];
        rng.fill_bytes(&mut session_iv)?;

        let body = encode_video_setup_plist(self.video_conn_id, &session_key, &session_iv);
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.video_conn_id);
        self.send_rtsp_request(
            "SETUP",
            &uri,
            &[("Content-Type", "application/x-apple-binary-plist")],
            &body,
        )?;
        self.video_params = Some(VideoSessionParams {
            data_port: 0,
            stream_conn_id: self.video_conn_id,
            session_key,
            session_iv,
        });
        Ok(())
    }

    fn send_volume_set_parameter(&mut self) -> Result<(), CoreError> {
        let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
        self.send_rtsp_request(
            "SET_PARAMETER",
            &uri,
            &[("Content-Type", "text/parameters")],
            b"volume: 0.000000\r\n",
        )
    }

    fn on_control_tcp_bytes(
        &mut self,
        now_ns: TimestampNs,
        data: &[u8],
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        self.record_now_ns(now_ns);
        self.hap_control.try_feed_ciphertext(data)?;
        while let Some(plaintext) = self.hap_control.poll_plaintext()? {
            self.http_control.feed(&plaintext);
            while let Some(msg) = self.http_control.next_message()? {
                let status_code = msg.status_code.ok_or_else(|| {
                    CoreError::ProtocolParse(
                        "RTSP control response missing status code".to_string(),
                    )
                })?;
                self.handle_control_response(
                    now_ns,
                    RtspResponse {
                        status_code,
                        headers: msg.headers,
                        body: msg.body,
                    },
                    rng,
                )?;
            }
        }
        Ok(())
    }

    fn handle_control_response(
        &mut self,
        now_ns: TimestampNs,
        resp: RtspResponse,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        let (req_tx_ns, req_kind) = resp
            .headers
            .get("cseq")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .and_then(|resp_cseq| {
                let pos = self
                    .pending_req_tx
                    .iter()
                    .position(|&(seq, _, _)| seq == resp_cseq)?;
                let (_, tx_ns, kind) = self.pending_req_tx.remove(pos)?;
                while self.pending_req_tx.front().is_some_and(|&(seq, _, _)| {
                    resp_cseq.wrapping_sub(seq) < (1u32 << 31) && seq != resp_cseq
                }) {
                    self.pending_req_tx.pop_front();
                }
                Some((tx_ns, kind))
            })
            .or_else(|| {
                if !resp.headers.contains_key("cseq") && self.pending_req_tx.len() == 1 {
                    self.pending_req_tx
                        .pop_front()
                        .map(|(_, tx_ns, kind)| (tx_ns, kind))
                } else {
                    None
                }
            })
            .unwrap_or((None, PendingRtspKind::Standard));

        // Drain pipelined in-session `OPTIONS *`, `POST /feedback`, or live `SET_PARAMETER`
        // volume replies that were already in flight when `request_video_reprobe` or
        // `start_teardown` transitioned `self.state` out of `Streaming`, preventing them from
        // being misinterpreted as `SETUP` / `TEARDOWN` replies.
        if !matches!(self.state, RtspSignalingState::Streaming { .. }) {
            match req_kind {
                PendingRtspKind::InSessionOptionsProbe => {
                    if resp.status_code != 200 {
                        self.in_session_options_enabled = false;
                        self.next_options_probe_ns = None;
                    } else if self.negotiated_protocol_ptp {
                        self.clock
                            .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    }
                    return Ok(());
                }
                PendingRtspKind::VolumeControl | PendingRtspKind::Metadata => {
                    if resp.status_code == 200 && self.negotiated_protocol_ptp {
                        self.clock
                            .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    }
                    return Ok(());
                }
                PendingRtspKind::Feedback => {
                    let tearing_down = matches!(
                        self.state,
                        RtspSignalingState::TeardownStreamsSent
                            | RtspSignalingState::TeardownSessionSent
                            | RtspSignalingState::Closed
                    );
                    if resp.status_code != 200 {
                        if !tearing_down
                            && !matches!(resp.status_code, 404 | 405 | 501)
                            && !(matches!(resp.status_code, 400 | 415)
                                && self.keep_alive_send_stats_as_body)
                        {
                            return Err(CoreError::RtspStatus {
                                status: resp.status_code,
                                message: describe_rtsp_failure("POST /feedback", resp.status_code),
                            });
                        }
                        return Ok(());
                    }
                    if self.negotiated_protocol_ptp {
                        self.clock
                            .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    }
                    return Ok(());
                }
                PendingRtspKind::Standard => {}
            }
        }

        match self.state.clone() {
            RtspSignalingState::OptionsSent => {
                if matches!(resp.status_code, 405 | 501) {
                    // Quirky third-party TV/speaker does not implement OPTIONS * on HAP control;
                    // disable in-session OPTIONS probes and proceed straight to Phase 1 SETUP.
                    self.in_session_options_enabled = false;
                } else if resp.status_code != 200 {
                    self.clear_handshake_deadline();
                    return Err(CoreError::RtspStatus {
                        status: resp.status_code,
                        message: describe_rtsp_failure("OPTIONS *", resp.status_code),
                    });
                }
                let use_ptp = self.initial_use_ptp();
                self.negotiated_protocol_ptp = use_ptp;
                self.clock.set_sender_master(!use_ptp);
                if use_ptp {
                    if resp.status_code == 200 {
                        self.clock
                            .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    }
                    self.send_control_setup(true)?;
                    self.state = RtspSignalingState::SetupControlSent { protocol_ptp: true };
                    self.arm_handshake_deadline_at(now_ns);
                } else {
                    if resp.status_code == 200 {
                        self.initial_options_obs = Some((resp.headers, req_tx_ns, now_ns));
                    }
                    if self.local_timing_port == 0 {
                        self.out_queue.push_back(ProtocolOutput::BindUdp {
                            channel: ChannelId::TimingUdp,
                        });
                        self.state =
                            RtspSignalingState::WaitingTimingUdpBind { is_fallback: false };
                        self.clear_handshake_deadline();
                    } else {
                        self.send_control_setup(false)?;
                        self.state = RtspSignalingState::SetupControlSent {
                            protocol_ptp: false,
                        };
                        self.arm_handshake_deadline_at(now_ns);
                    }
                }
            }
            RtspSignalingState::SetupControlSent { protocol_ptp } => {
                if resp.status_code != 200 {
                    if !self.phase1_fallback_attempted {
                        if !protocol_ptp
                            && self.timing_preference
                                == TimingProtocolPreference::NtpWithPtpFallback
                        {
                            // Receiver rejected Phase 1 `"NTP"` -> close `TimingUdp`, switch clock
                            // to `"PTP"` disciplined mode, and retry Phase 1 with `"PTP"` on the
                            // exact same RTSP session URI.
                            self.phase1_fallback_attempted = true;
                            if self.local_timing_port > 0 {
                                self.out_queue.push_back(ProtocolOutput::CloseChannel {
                                    channel: ChannelId::TimingUdp,
                                });
                                self.local_timing_port = 0;
                            }
                            self.negotiated_protocol_ptp = true;
                            self.clock.set_sender_master(false);
                            if let Some((opt_hdrs, opt_tx_ns, opt_rx_ns)) =
                                self.initial_options_obs.take()
                            {
                                self.clock
                                    .observe_rtsp_headers_at(&opt_hdrs, opt_tx_ns, opt_rx_ns);
                            }
                            self.clock
                                .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                            self.send_control_setup(true)?;
                            self.state =
                                RtspSignalingState::SetupControlSent { protocol_ptp: true };
                            self.arm_handshake_deadline_at(now_ns);
                            return Ok(());
                        }
                        if protocol_ptp
                            && self.timing_preference
                                == TimingProtocolPreference::PtpWithNtpFallback
                        {
                            // Receiver rejected Phase 1 `"PTP"` -> switch clock to sender-master
                            // `"NTP"` mode, pre-bind `TimingUdp` `"timingPort"`, and retry Phase 1 `"NTP"`.
                            self.phase1_fallback_attempted = true;
                            self.negotiated_protocol_ptp = false;
                            self.timing_fallback_reason =
                                Some(TimingFallbackReason::ReceiverRejectedPtpSetup {
                                    status: resp.status_code,
                                });
                            self.clock.set_sender_master(true);
                            if self.local_timing_port == 0 {
                                self.out_queue.push_back(ProtocolOutput::BindUdp {
                                    channel: ChannelId::TimingUdp,
                                });
                                self.state =
                                    RtspSignalingState::WaitingTimingUdpBind { is_fallback: true };
                                self.clear_handshake_deadline();
                            } else {
                                self.send_control_setup(false)?;
                                self.state = RtspSignalingState::SetupControlSent {
                                    protocol_ptp: false,
                                };
                                self.arm_handshake_deadline_at(now_ns);
                            }
                            return Ok(());
                        }
                    }
                    if !protocol_ptp
                        && self.phase1_fallback_attempted
                        && self.timing_fallback_reason
                            == Some(TimingFallbackReason::ReceiverRejectedPtpSetup { status: 200 })
                    {
                        // A receiver that already accepted Phase 1 with an implicit 200 OK NTP
                        // downgrade rejected our follow-up Phase 1 NTP re-SETUP: keep the bound
                        // `TimingUdp` socket and initial `eventPort`/`remote_timing_port`, emit
                        // an outbound `0xD2` hole-punch when `remote_timing_port > 0`, and proceed.
                        self.negotiated_protocol_ptp = false;
                        self.timing_protocol_negotiated = Some(TimingProtocol::Ntp);
                        self.clock.set_sender_master(true);
                        if self.local_timing_port > 0 && self.remote_timing_port > 0 {
                            let tx_now_ns = self.last_now_ns.unwrap_or(now_ns);
                            let punch =
                                pack_ntp_timing_request(self.clock.now_ntp_compact_at(tx_now_ns));
                            self.out_queue.push_back(ProtocolOutput::SendUdp {
                                channel: ChannelId::TimingUdp,
                                port: self.remote_timing_port,
                                bytes: punch.to_vec(),
                            });
                        }
                        if self.event_port > 0 {
                            self.out_queue.push_back(ProtocolOutput::ConnectTcp {
                                channel: ChannelId::EventTcp,
                                port: self.event_port,
                            });
                        }
                        self.out_queue.push_back(ProtocolOutput::BindUdp {
                            channel: ChannelId::AudioControlUdp,
                        });
                        self.state = RtspSignalingState::WaitingAudioControlUdpBind;
                        self.clear_handshake_deadline();
                        return Ok(());
                    }
                    if self.local_timing_port > 0 {
                        self.out_queue.push_back(ProtocolOutput::CloseChannel {
                            channel: ChannelId::TimingUdp,
                        });
                        self.local_timing_port = 0;
                    }
                    self.clear_handshake_deadline();
                    return Err(CoreError::RtspStatus {
                        status: resp.status_code,
                        message: describe_rtsp_failure("Phase 1 Control SETUP", resp.status_code),
                    });
                }

                let mut effective_ptp = protocol_ptp;
                self.remote_timing_port = 0;

                let mut clock_id = 0u64;
                let mut peer_list_non_empty = false;
                let mut receiver_forced_ntp_downgrade = false;
                if !resp.body.is_empty() {
                    let parsed = parse_bplist(&resp.body)?;
                    if let Some(dict) = parsed.as_dict() {
                        if let Some(ep) =
                            parse_optional_port_u16(dict, "eventPort", "Phase 1 Control SETUP")?
                        {
                            self.event_port = ep;
                        }
                        if let Some(tp) =
                            parse_optional_port_u16(dict, "timingPort", "Phase 1 Control SETUP")?
                        {
                            self.remote_timing_port = tp;
                        }
                        if let Some(sr) = dict.get("skipRecord").and_then(parse_bplist_bool_lenient)
                        {
                            self.skip_record = sr;
                        }
                        let resp_timing_proto = dict
                            .get("timingProtocol")
                            .and_then(BplistValue::as_str)
                            .map(str::trim);
                        let has_ptp_peer_info = dict.contains_key("timingPeerInfo");
                        let has_ptp_peer_list = dict.contains_key("timingPeerList");
                        let receiver_forced_ntp = is_receiver_forced_ntp_downgrade(
                            effective_ptp,
                            self.timing_preference,
                            resp_timing_proto,
                            self.remote_timing_port,
                            has_ptp_peer_info,
                            has_ptp_peer_list,
                        );
                        if receiver_forced_ntp {
                            receiver_forced_ntp_downgrade = true;
                            effective_ptp = false;
                            self.timing_fallback_reason =
                                Some(TimingFallbackReason::ReceiverRejectedPtpSetup {
                                    status: 200,
                                });
                        } else if effective_ptp {
                            if let Some(tpi) =
                                dict.get("timingPeerInfo").and_then(BplistValue::as_dict)
                            {
                                if let Some(cid) = tpi.get("ClockID").and_then(BplistValue::as_u64)
                                {
                                    clock_id = cid;
                                }
                            }
                            if let Some(tpl) =
                                dict.get("timingPeerList").and_then(BplistValue::as_array)
                            {
                                peer_list_non_empty = !tpl.is_empty();
                                if clock_id == 0 {
                                    for entry in tpl {
                                        if let Some(cid) = entry
                                            .as_dict()
                                            .and_then(|d| d.get("ClockID"))
                                            .and_then(BplistValue::as_u64)
                                        {
                                            if cid != 0 {
                                                clock_id = cid;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Receiver accepted Phase 1 PTP with 200 OK but implicitly downgraded timing to
                // NTP while our `local_timing_port == 0` (Phase 1 never advertised a sender
                // `timingPort`): bind `TimingUdp` and re-send Phase 1 `"NTP"` carrying our bound
                // `timingPort` so the receiver performs full `0xD2 -> 0xD3` clock calibration
                // instead of running uncalibrated half-NTP!
                if receiver_forced_ntp_downgrade
                    && !self.phase1_fallback_attempted
                    && self.local_timing_port == 0
                {
                    self.phase1_fallback_attempted = true;
                    self.negotiated_protocol_ptp = false;
                    self.clock.set_sender_master(true);
                    self.out_queue.push_back(ProtocolOutput::BindUdp {
                        channel: ChannelId::TimingUdp,
                    });
                    self.state = RtspSignalingState::WaitingTimingUdpBind { is_fallback: true };
                    self.clear_handshake_deadline();
                    return Ok(());
                }

                self.negotiated_protocol_ptp = effective_ptp;
                self.clock.set_sender_master(!effective_ptp);
                if effective_ptp {
                    self.timing_protocol_negotiated = Some(TimingProtocol::Ptp);
                    self.clock
                        .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    if clock_id != 0 {
                        self.clock.set_timeline_id(clock_id);
                    }
                } else {
                    self.timing_protocol_negotiated = Some(TimingProtocol::Ntp);
                    if self.timing_fallback_reason.is_none() {
                        self.timing_fallback_reason = Some(if !self.supports_ptp {
                            TimingFallbackReason::ReceiverLacksPtp
                        } else {
                            TimingFallbackReason::PrimaryConfigured
                        });
                    }
                }
                self.ptp_clock_list_empty = effective_ptp && clock_id == 0 && !peer_list_non_empty;

                if !self.negotiated_protocol_ptp {
                    if self.local_timing_port == 0 {
                        self.out_queue.push_back(ProtocolOutput::BindUdp {
                            channel: ChannelId::TimingUdp,
                        });
                    } else if self.remote_timing_port > 0 {
                        let tx_now_ns = self.last_now_ns.unwrap_or(now_ns);
                        let punch =
                            pack_ntp_timing_request(self.clock.now_ntp_compact_at(tx_now_ns));
                        self.out_queue.push_back(ProtocolOutput::SendUdp {
                            channel: ChannelId::TimingUdp,
                            port: self.remote_timing_port,
                            bytes: punch.to_vec(),
                        });
                    }
                }

                if self.event_port > 0 {
                    self.out_queue.push_back(ProtocolOutput::ConnectTcp {
                        channel: ChannelId::EventTcp,
                        port: self.event_port,
                    });
                }
                self.out_queue.push_back(ProtocolOutput::BindUdp {
                    channel: ChannelId::AudioControlUdp,
                });
                self.state = RtspSignalingState::WaitingAudioControlUdpBind;
                self.clear_handshake_deadline();
            }
            RtspSignalingState::SetupAudioSent {
                audio_format,
                used_feature_59,
                local_ctrl_port,
                audio_key,
            } => {
                if resp.status_code != 200 {
                    if used_feature_59 {
                        // Step 1: Retry same audio format with legacy top-level controlPort and a
                        // fresh `streamConnectionID` (preserving RTSP session URI `rtsp_session_id`).
                        self.audio_conn_id =
                            next_distinct_positive_u64_with_rng(rng, self.audio_conn_id)?;
                        self.send_audio_setup(
                            &audio_key,
                            local_ctrl_port,
                            audio_format,
                            false,
                            true,
                        )?;
                        self.state = RtspSignalingState::SetupAudioSent {
                            audio_format,
                            used_feature_59: false,
                            local_ctrl_port,
                            audio_key,
                        };
                        self.arm_handshake_deadline_at(now_ns);
                        return Ok(());
                    }
                    if audio_format != RealtimeAudioFormat::Alac44kHz16BitStereo {
                        // Step 2: Receiver rejected 48,000 Hz -> automatically fall back to
                        // universal 44,100 Hz ALAC (0x40000), starting with Feature 59 and a
                        // fresh `streamConnectionID` (preserving RTSP session URI `rtsp_session_id`)!
                        self.audio_conn_id =
                            next_distinct_positive_u64_with_rng(rng, self.audio_conn_id)?;
                        let fallback_fmt = RealtimeAudioFormat::Alac44kHz16BitStereo;
                        self.send_audio_setup(
                            &audio_key,
                            local_ctrl_port,
                            fallback_fmt,
                            true,
                            true,
                        )?;
                        self.state = RtspSignalingState::SetupAudioSent {
                            audio_format: fallback_fmt,
                            used_feature_59: true,
                            local_ctrl_port,
                            audio_key,
                        };
                        self.arm_handshake_deadline_at(now_ns);
                        return Ok(());
                    }
                    if !self.audio_setup_omitted_redundant {
                        // Step 3: Minimal legacy 44.1 kHz ALAC fallback omitting `redundantAudio`
                        // for quirky third-party TVs/speakers.
                        self.audio_setup_omitted_redundant = true;
                        self.audio_conn_id =
                            next_distinct_positive_u64_with_rng(rng, self.audio_conn_id)?;
                        self.send_audio_setup(
                            &audio_key,
                            local_ctrl_port,
                            RealtimeAudioFormat::Alac44kHz16BitStereo,
                            false,
                            false,
                        )?;
                        self.state = RtspSignalingState::SetupAudioSent {
                            audio_format: RealtimeAudioFormat::Alac44kHz16BitStereo,
                            used_feature_59: false,
                            local_ctrl_port,
                            audio_key,
                        };
                        self.arm_handshake_deadline_at(now_ns);
                        return Ok(());
                    }
                    self.clear_handshake_deadline();
                    return Err(CoreError::RtspStatus {
                        status: resp.status_code,
                        message: describe_rtsp_failure("Phase 2 Audio SETUP", resp.status_code),
                    });
                }

                if self.negotiated_protocol_ptp {
                    self.clock
                        .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                }
                let parsed = parse_bplist(&resp.body)?;
                let (data_port, control_port) = extract_audio_ports_from_bplist(&parsed)?;
                let arrival_to_render_latency_ms = extract_arrival_to_render_latency_ms(&parsed);
                self.audio_params = Some(SansIoAudioParams {
                    data_port,
                    control_port,
                    local_control_port: local_ctrl_port,
                    audio_key,
                    audio_format,
                    redundant_audio: !self.audio_setup_omitted_redundant,
                    arrival_to_render_latency_ms,
                });

                if self.stream_mode.includes_video() {
                    self.send_video_setup(rng)?;
                    self.state = RtspSignalingState::SetupVideoSent {
                        is_cipher_reprobe: false,
                    };
                    self.arm_handshake_deadline_at(now_ns);
                } else if !self.skip_record {
                    // AudioOnly mode: skip Phase 3 Video SETUP (streamType = 110) completely!
                    let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
                    let rtp_info = format!("seq=1;rtptime={}", self.negotiated_audio_sample_rate());
                    self.send_rtsp_request(
                        "RECORD",
                        &uri,
                        &[("Range", "npt=0-"), ("RTP-Info", rtp_info.as_str())],
                        &[],
                    )?;
                    self.state = RtspSignalingState::RecordSent;
                    self.arm_handshake_deadline_at(now_ns);
                } else {
                    self.send_volume_set_parameter()?;
                    self.state = RtspSignalingState::SetParamVol1Sent;
                    self.arm_handshake_deadline_at(now_ns);
                }
            }
            RtspSignalingState::SetupVideoSent { is_cipher_reprobe } => {
                if resp.status_code != 200 {
                    self.clear_handshake_deadline();
                    return Err(CoreError::RtspStatus {
                        status: resp.status_code,
                        message: describe_rtsp_failure("Phase 3 Video SETUP", resp.status_code),
                    });
                }

                if self.negotiated_protocol_ptp {
                    self.clock
                        .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                }
                let parsed = parse_bplist(&resp.body)?;
                let data_port = extract_video_data_port(&parsed)?;
                if let Some(vp) = self.video_params.as_mut() {
                    vp.data_port = data_port;
                }

                if is_cipher_reprobe {
                    self.signaling_ready_notified = true;
                    self.next_options_probe_ns = None;
                    self.clear_handshake_deadline();
                    self.state = RtspSignalingState::Streaming {
                        next_feedback_ns: now_ns.saturating_add(FEEDBACK_INTERVAL_NS),
                    };
                } else if !self.skip_record {
                    let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
                    let rtp_info = format!("seq=1;rtptime={}", self.negotiated_audio_sample_rate());
                    self.send_rtsp_request(
                        "RECORD",
                        &uri,
                        &[("Range", "npt=0-"), ("RTP-Info", rtp_info.as_str())],
                        &[],
                    )?;
                    self.state = RtspSignalingState::RecordSent;
                    self.arm_handshake_deadline_at(now_ns);
                } else {
                    self.send_volume_set_parameter()?;
                    self.state = RtspSignalingState::SetParamVol1Sent;
                    self.arm_handshake_deadline_at(now_ns);
                }
            }
            RtspSignalingState::RecordSent => {
                if resp.status_code == 200 {
                    if self.negotiated_protocol_ptp {
                        self.clock
                            .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    }
                } else if matches!(resp.status_code, 405 | 455 | 501) {
                    // Quirky third-party TVs/speakers start playback implicitly on SETUP.
                    self.skip_record = true;
                } else {
                    self.clear_handshake_deadline();
                    return Err(CoreError::RtspStatus {
                        status: resp.status_code,
                        message: describe_rtsp_failure("RECORD", resp.status_code),
                    });
                }
                self.send_volume_set_parameter()?;
                self.state = RtspSignalingState::SetParamVol1Sent;
                self.arm_handshake_deadline_at(now_ns);
            }
            RtspSignalingState::SetParamVol1Sent => {
                if resp.status_code == 200 && self.negotiated_protocol_ptp {
                    self.clock
                        .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                }
                self.send_volume_set_parameter()?;
                self.state = RtspSignalingState::SetParamVol2Sent;
                self.arm_handshake_deadline_at(now_ns);
            }
            RtspSignalingState::SetParamVol2Sent => {
                if resp.status_code == 200 && self.negotiated_protocol_ptp {
                    self.clock
                        .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                }
                self.signaling_ready_notified = true;
                self.next_options_probe_ns = None;
                self.clear_handshake_deadline();
                self.state = RtspSignalingState::Streaming {
                    next_feedback_ns: now_ns.saturating_add(FEEDBACK_INTERVAL_NS),
                };
            }
            RtspSignalingState::Streaming { .. } => {
                if req_kind == PendingRtspKind::InSessionOptionsProbe {
                    if resp.status_code != 200 {
                        // Receiver rejected in-session `OPTIONS *` -> disable further `OPTIONS *`
                        // probes gracefully without terminating the active cast stream.
                        self.in_session_options_enabled = false;
                        self.next_options_probe_ns = None;
                        return Ok(());
                    }
                    if self.negotiated_protocol_ptp {
                        self.clock
                            .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    }
                    return Ok(());
                }
                if matches!(
                    req_kind,
                    PendingRtspKind::VolumeControl | PendingRtspKind::Metadata
                ) {
                    // Fixed-volume / line-out or non-DMAP receivers may return 400/415/451/501 on
                    // SET_PARAMETER volume/metadata/artwork/progress; never drop an active stream.
                    if resp.status_code == 200 && self.negotiated_protocol_ptp {
                        self.clock
                            .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    }
                    return Ok(());
                }

                if resp.status_code != 200 {
                    if matches!(resp.status_code, 400 | 415) && self.keep_alive_send_stats_as_body {
                        // Quirky receiver rejected binary-plist stats body on /feedback; fall back
                        // to empty-body /feedback for subsequent heartbeats.
                        self.keep_alive_send_stats_as_body = false;
                        return Ok(());
                    }
                    if matches!(resp.status_code, 404 | 405 | 501) {
                        self.keep_alive_send_stats_as_body = false;
                        return Ok(());
                    }
                    return Err(CoreError::RtspStatus {
                        status: resp.status_code,
                        message: describe_rtsp_failure("POST /feedback", resp.status_code),
                    });
                }
                if self.negotiated_protocol_ptp {
                    let had_ts =
                        self.clock
                            .observe_rtsp_headers_at(&resp.headers, req_tx_ns, now_ns);
                    if !had_ts && self.in_session_options_enabled {
                        if self.next_options_probe_ns.is_none() {
                            self.next_options_probe_ns =
                                Some(now_ns.saturating_add(FEEDBACK_INTERVAL_NS / 2));
                        }
                    } else if had_ts {
                        self.next_options_probe_ns = None;
                    }
                }
            }
            RtspSignalingState::TeardownStreamsSent => {
                let uri = format!("rtsp://{}/{}", self.target_host_port, self.rtsp_session_id);
                let empty_body = encode_bplist(&BplistValue::Dict(BTreeMap::new()));
                self.send_rtsp_request(
                    "TEARDOWN",
                    &uri,
                    &[("Content-Type", "application/x-apple-binary-plist")],
                    &empty_body,
                )?;
                self.state = RtspSignalingState::TeardownSessionSent;
            }
            RtspSignalingState::TeardownSessionSent => {
                if self.local_timing_port > 0 {
                    self.out_queue.push_back(ProtocolOutput::CloseChannel {
                        channel: ChannelId::TimingUdp,
                    });
                    self.local_timing_port = 0;
                }
                if self.event_port > 0 {
                    self.out_queue.push_back(ProtocolOutput::CloseChannel {
                        channel: ChannelId::EventTcp,
                    });
                }
                self.out_queue.push_back(ProtocolOutput::CloseChannel {
                    channel: ChannelId::ControlTcp,
                });
                self.out_queue
                    .push_back(ProtocolOutput::Event(SessionEvent::Torndown));
                self.state = RtspSignalingState::Closed;
            }
            RtspSignalingState::Init
            | RtspSignalingState::WaitingTimingUdpBind { .. }
            | RtspSignalingState::WaitingAudioControlUdpBind
            | RtspSignalingState::Closed => {}
        }
        Ok(())
    }

    fn on_event_tcp_bytes(&mut self, data: &[u8]) -> Result<(), CoreError> {
        self.hap_event.try_feed_ciphertext(data)?;
        while let Some(plaintext) = self.hap_event.poll_plaintext()? {
            if self
                .http_event
                .remaining()
                .len()
                .saturating_add(plaintext.len())
                > MAX_EVENT_DECODER_BUFFER
            {
                return Err(CoreError::ProtocolParse(
                    "RTSP EventTcp plaintext buffer exceeded limit".to_string(),
                ));
            }
            self.http_event.feed(&plaintext);
        }

        while let Some(msg) = self.http_event.next_message()? {
            let cseq = validate_event_cseq(msg.header("cseq"))?;

            if !msg.body.is_empty()
                && self.negotiated_protocol_ptp
                && !self.clock.is_sender_master()
            {
                if let Ok(plist) = parse_bplist(&msg.body) {
                    if let Some(root) = plist.as_dict() {
                        if root.get("type").and_then(BplistValue::as_str)
                            == Some("updateTimingPeerInfo")
                        {
                            let cid = root
                                .get("value")
                                .and_then(BplistValue::as_dict)
                                .and_then(|v| v.get("ClockID"))
                                .and_then(BplistValue::as_u64)
                                .or_else(|| root.get("ClockID").and_then(BplistValue::as_u64));
                            if let Some(clock_id) = cid {
                                if clock_id != 0 {
                                    self.clock.set_timeline_id(clock_id);
                                    self.updated_clock_id = Some(clock_id);
                                }
                            }
                        }
                    }
                }
            }

            let reply = format!(
                "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nServer: AirTunes/320.20\r\nContent-Length: 0\r\n\r\n"
            );
            let out_bytes = self.hap_event.encrypt_bytes(reply.as_bytes())?;
            self.out_queue.push_back(ProtocolOutput::SendTcp {
                channel: ChannelId::EventTcp,
                bytes: out_bytes,
            });
        }
        Ok(())
    }
}

impl SansIoProtocol for RtspSignalingMachine {
    fn handle_input(
        &mut self,
        now_ns: TimestampNs,
        input: ProtocolInput<'_>,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        self.record_now_ns(now_ns);
        if self.is_awaiting_handshake_response() && self.step_deadline_ns.is_none() {
            self.arm_handshake_deadline();
        }
        match input {
            ProtocolInput::TcpConnected {
                channel: ChannelId::ControlTcp,
                local_ip,
            } => {
                if local_ip.is_some() {
                    self.local_ipv4 = local_ip;
                }
                if self.state == RtspSignalingState::Init {
                    self.start()?;
                }
            }
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data,
            } => {
                self.on_control_tcp_bytes(now_ns, data, rng)?;
            }
            ProtocolInput::TcpBytes {
                channel: ChannelId::EventTcp,
                data,
            } => {
                self.on_event_tcp_bytes(data)?;
            }
            ProtocolInput::UdpBound {
                channel: ChannelId::TimingUdp,
                local_port,
            } => {
                self.local_timing_port = local_port;
                if matches!(self.state, RtspSignalingState::WaitingTimingUdpBind { .. }) {
                    self.negotiated_protocol_ptp = false;
                    self.clock.set_sender_master(true);
                    self.send_control_setup(false)?;
                    self.state = RtspSignalingState::SetupControlSent {
                        protocol_ptp: false,
                    };
                    self.arm_handshake_deadline_at(now_ns);
                } else if !self.negotiated_protocol_ptp && self.remote_timing_port > 0 {
                    let punch = pack_ntp_timing_request(self.clock.now_ntp_compact_at(now_ns));
                    self.out_queue.push_back(ProtocolOutput::SendUdp {
                        channel: ChannelId::TimingUdp,
                        port: self.remote_timing_port,
                        bytes: punch.to_vec(),
                    });
                }
            }
            ProtocolInput::UdpDatagram {
                channel: ChannelId::TimingUdp,
                src_port,
                data,
            } => {
                if data.len() >= 2 && matches!(data[1], NTP_TIMING_RESP_PAYLOAD_TYPE | 0x53) {
                    // Inbound `0xD3` reply to our outbound `0xD2` conntrack hole-punch:
                    // safely ignore without bumping `last_ntp` or `ntp_timing_responses_sent`.
                } else if data.len() == NTP_TIMING_PACKET_LEN
                    && (data[0] & 0xC0) == 0x80
                    && matches!(data[1], 0xD2 | 0x52)
                {
                    let reset_window = self
                        .ntp_resp_window_start_ns
                        .is_none_or(|start| now_ns.saturating_sub(start) >= 1_000_000_000);
                    if reset_window {
                        self.ntp_resp_window_start_ns = Some(now_ns);
                        self.ntp_resp_in_window = 0;
                    }
                    if self.ntp_resp_in_window < MAX_NTP_RESPONSES_PER_SEC {
                        let rx_ntp = self.clock.now_ntp_compact_at(now_ns);
                        let tx_ntp = self
                            .clock
                            .now_ntp_compact_at(now_ns)
                            .max(rx_ntp.saturating_add(1));
                        if let Some(reply) = pack_ntp_timing_response(data, rx_ntp, tx_ntp) {
                            if src_port > 0 {
                                self.ntp_resp_in_window = self.ntp_resp_in_window.saturating_add(1);
                                self.ntp_timing_responses_sent =
                                    self.ntp_timing_responses_sent.saturating_add(1);
                                self.out_queue.push_back(ProtocolOutput::SendUdp {
                                    channel: ChannelId::TimingUdp,
                                    port: src_port,
                                    bytes: reply.to_vec(),
                                });
                            }
                        }
                    }
                }
            }
            ProtocolInput::UdpBound {
                channel: ChannelId::AudioControlUdp,
                local_port,
            } => {
                if self.state == RtspSignalingState::WaitingAudioControlUdpBind {
                    let mut audio_key = [0u8; 32];
                    rng.fill_bytes(&mut audio_key)?;
                    let audio_format = self.preferred_audio_format;
                    self.audio_setup_omitted_redundant = false;
                    self.send_audio_setup(&audio_key, local_port, audio_format, true, true)?;
                    self.state = RtspSignalingState::SetupAudioSent {
                        audio_format,
                        used_feature_59: true,
                        local_ctrl_port: local_port,
                        audio_key,
                    };
                    self.arm_handshake_deadline_at(now_ns);
                }
            }
            ProtocolInput::RequestTeardown => {
                self.start_teardown()?;
            }
            _ => {}
        }
        Ok(())
    }

    fn poll_output(&mut self) -> Option<ProtocolOutput> {
        self.out_queue.pop_front()
    }

    fn poll_timeout(&self) -> Option<TimestampNs> {
        match self.state {
            RtspSignalingState::Streaming { next_feedback_ns } => {
                match self.next_options_probe_ns {
                    Some(opt_ns)
                        if self.negotiated_protocol_ptp && self.in_session_options_enabled =>
                    {
                        Some(next_feedback_ns.min(opt_ns))
                    }
                    _ => Some(next_feedback_ns),
                }
            }
            RtspSignalingState::OptionsSent
            | RtspSignalingState::SetupControlSent { .. }
            | RtspSignalingState::SetupAudioSent { .. }
            | RtspSignalingState::SetupVideoSent { .. }
            | RtspSignalingState::RecordSent
            | RtspSignalingState::SetParamVol1Sent
            | RtspSignalingState::SetParamVol2Sent => self.step_deadline_ns,
            _ => None,
        }
    }

    fn handle_timeout(
        &mut self,
        now_ns: TimestampNs,
        _rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        self.record_now_ns(now_ns);
        if self.is_awaiting_handshake_response() {
            match self.step_deadline_ns {
                Some(deadline_ns) => {
                    if now_ns >= deadline_ns {
                        self.clear_handshake_deadline();
                        let stage = match self.state {
                            RtspSignalingState::OptionsSent => "OPTIONS *",
                            RtspSignalingState::SetupControlSent { .. } => "Phase 1 Control SETUP",
                            RtspSignalingState::SetupAudioSent { .. } => "Phase 2 Audio SETUP",
                            RtspSignalingState::SetupVideoSent { .. } => "Phase 3 Video SETUP",
                            RtspSignalingState::RecordSent => "RECORD",
                            RtspSignalingState::SetParamVol1Sent
                            | RtspSignalingState::SetParamVol2Sent => "SET_PARAMETER",
                            _ => "handshake",
                        };
                        return Err(CoreError::Network(format!(
                            "RTSP handshake timed out waiting for receiver response during {stage}"
                        )));
                    }
                }
                None => {
                    self.arm_handshake_deadline_at(now_ns);
                }
            }
            return Ok(());
        }
        if let RtspSignalingState::Streaming { next_feedback_ns } = self.state {
            if now_ns >= next_feedback_ns {
                if self.keep_alive_send_stats_as_body {
                    let body = encode_feedback_stats_plist(
                        self.feedback_video_frames,
                        self.feedback_audio_packets,
                        self.stream_mode.includes_video(),
                    );
                    self.send_rtsp_request_with_kind(
                        "POST",
                        "/feedback",
                        &[("Content-Type", "application/x-apple-binary-plist")],
                        &body,
                        PendingRtspKind::Feedback,
                    )?;
                } else {
                    self.send_rtsp_request_with_kind(
                        "POST",
                        "/feedback",
                        &[],
                        &[],
                        PendingRtspKind::Feedback,
                    )?;
                }
                self.feedback_count += 1;
                let next_grid = if now_ns.saturating_sub(next_feedback_ns) < FEEDBACK_INTERVAL_NS {
                    next_feedback_ns.saturating_add(FEEDBACK_INTERVAL_NS)
                } else {
                    now_ns.saturating_add(FEEDBACK_INTERVAL_NS)
                };
                self.state = RtspSignalingState::Streaming {
                    next_feedback_ns: next_grid,
                };
                if let Some(opt_ns) = self.next_options_probe_ns {
                    if opt_ns <= now_ns.saturating_add(250_000_000) {
                        self.next_options_probe_ns = Some(now_ns.saturating_add(250_000_000));
                    }
                }
            } else if self.negotiated_protocol_ptp && self.in_session_options_enabled {
                if let Some(opt_ns) = self.next_options_probe_ns {
                    if now_ns >= opt_ns {
                        self.send_rtsp_request_with_kind(
                            "OPTIONS",
                            "*",
                            &[],
                            &[],
                            PendingRtspKind::InSessionOptionsProbe,
                        )?;
                        self.options_probe_count = self.options_probe_count.saturating_add(1);
                        // Probe #1 fires at `~3.0 s` (`< 4.0 s` `MIN_SERVO_FREQ_BASELINE_NS`).
                        // Step probe #2 by `+2.0 s` (`~5.0 s`, staggered `1.0 s` halfway between
                        // `2.0 s` `/feedback` ticks) so `freq_ppb` begins integrating immediately
                        // past the `4.0 s` baseline, then maintain steady `4.0 s` spacing.
                        let step_ns = if self.options_probe_count == 1 {
                            FEEDBACK_INTERVAL_NS
                        } else {
                            OPTIONS_PROBE_INTERVAL_NS
                        };
                        let next_opt = if now_ns.saturating_sub(opt_ns) < step_ns {
                            opt_ns.saturating_add(step_ns)
                        } else {
                            now_ns.saturating_add(step_ns)
                        };
                        let adjusted_opt = if next_opt.abs_diff(next_feedback_ns) < 250_000_000 {
                            next_feedback_ns.saturating_add(FEEDBACK_INTERVAL_NS / 2)
                        } else {
                            next_opt
                        };
                        self.next_options_probe_ns = Some(adjusted_opt);
                    }
                }
            }
        }
        Ok(())
    }
}

fn encode_feedback_stats_plist(
    video_frames: u64,
    audio_packets: u64,
    include_video: bool,
) -> Vec<u8> {
    let mut streams = Vec::with_capacity(if include_video { 2 } else { 1 });
    if include_video {
        streams.push(BplistValue::Dict(BTreeMap::from([
            ("type".to_string(), BplistValue::UInt(110)),
            ("framesSent".to_string(), BplistValue::UInt(video_frames)),
        ])));
    }
    streams.push(BplistValue::Dict(BTreeMap::from([
        ("type".to_string(), BplistValue::UInt(96)),
        ("packetsSent".to_string(), BplistValue::UInt(audio_packets)),
    ])));
    let mut dict = BTreeMap::new();
    dict.insert("streams".to_string(), BplistValue::Array(streams));
    encode_bplist(&BplistValue::Dict(dict))
}

fn random_positive_u64_with_rng(rng: &mut dyn RngSource) -> Result<u64, CoreError> {
    let mut b = [0u8; 8];
    rng.fill_bytes(&mut b)?;
    let v = u64::from_be_bytes(b) & 0x7FFF_FFFF_FFFF_FFFF;
    Ok(if v == 0 { 1 } else { v })
}

fn next_distinct_positive_u64_with_rng(
    rng: &mut dyn RngSource,
    prev: u64,
) -> Result<u64, CoreError> {
    let mut next = random_positive_u64_with_rng(rng)?;
    if next == prev {
        next = (prev.wrapping_add(1)) & 0x7FFF_FFFF_FFFF_FFFF;
        if next == 0 {
            next = 1;
        }
    }
    Ok(next)
}

#[inline]
fn is_receiver_forced_ntp_downgrade(
    requested_ptp: bool,
    timing_preference: TimingProtocolPreference,
    resp_timing_proto: Option<&str>,
    remote_timing_port: u16,
    has_ptp_peer_info: bool,
    has_ptp_peer_list: bool,
) -> bool {
    requested_ptp
        && timing_preference == TimingProtocolPreference::PtpWithNtpFallback
        && (resp_timing_proto.is_some_and(|s| s.eq_ignore_ascii_case("ntp"))
            || (resp_timing_proto.is_none_or(|s| !s.eq_ignore_ascii_case("ptp"))
                && remote_timing_port > 0
                && !has_ptp_peer_info
                && !has_ptp_peer_list))
}

fn encode_control_setup_plist(
    device_id: &str,
    session_uuid: &str,
    local_ipv4: Option<[u8; 4]>,
    use_ptp: bool,
    local_timing_port: u16,
    is_screen_mirroring: bool,
) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(
        "deviceID".to_string(),
        BplistValue::String(device_id.to_string()),
    );
    root.insert(
        "macAddress".to_string(),
        BplistValue::String(device_id.to_string()),
    );
    root.insert(
        "sessionUUID".to_string(),
        BplistValue::String(session_uuid.to_string()),
    );
    root.insert(
        "sourceVersion".to_string(),
        BplistValue::String("320.20".to_string()),
    );
    root.insert(
        "timingProtocol".to_string(),
        BplistValue::String(if use_ptp { "PTP" } else { "NTP" }.to_string()),
    );
    root.insert(
        "name".to_string(),
        BplistValue::String("ThrowBeam".to_string()),
    );
    root.insert(
        "model".to_string(),
        BplistValue::String("Linux".to_string()),
    );
    root.insert(
        "osBuildVersion".to_string(),
        BplistValue::String("13F69".to_string()),
    );
    root.insert(
        "isScreenMirroringSession".to_string(),
        BplistValue::Bool(is_screen_mirroring),
    );
    root.insert("updateSessionRequest".to_string(), BplistValue::Bool(false));
    root.insert(
        "combinedGetInfoWithControlSetup".to_string(),
        BplistValue::Bool(true),
    );

    if use_ptp {
        let mut addresses = Vec::new();
        if let Some(octets) = local_ipv4 {
            let ip = Ipv4Addr::from(octets);
            if !ip.is_loopback() && !ip.is_unspecified() {
                addresses.push(BplistValue::String(ip.to_string()));
            }
        }

        let mut peer_info = BTreeMap::new();
        peer_info.insert("Addresses".to_string(), BplistValue::Array(addresses));
        peer_info.insert("ID".to_string(), BplistValue::String(device_id.to_string()));
        peer_info.insert(
            "SupportsClockPortMatchingOverride".to_string(),
            BplistValue::Bool(true),
        );
        root.insert(
            "timingPeerInfo".to_string(),
            BplistValue::Dict(peer_info.clone()),
        );
        root.insert(
            "timingPeerList".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(peer_info)]),
        );
    } else if local_timing_port > 0 {
        root.insert(
            "timingPort".to_string(),
            BplistValue::UInt(u64::from(local_timing_port)),
        );
    }

    encode_bplist(&BplistValue::Dict(root))
}

fn encode_video_setup_plist(
    video_conn_id: u64,
    session_key: &[u8; 32],
    session_iv: &[u8; 16],
) -> Vec<u8> {
    let mut stream_dict = BTreeMap::new();
    stream_dict.insert("type".to_string(), BplistValue::UInt(110));
    stream_dict.insert(
        "streamConnectionID".to_string(),
        BplistValue::UInt(video_conn_id),
    );
    stream_dict.insert("latencyMs".to_string(), BplistValue::UInt(16));
    stream_dict.insert("shk".to_string(), BplistValue::Data(session_key.to_vec()));
    stream_dict.insert("shiv".to_string(), BplistValue::Data(session_iv.to_vec()));

    let ts_names = ["SubSu", "BePxT", "AfPxT", "BefEn", "EmEnc"];
    let ts_items: Vec<BplistValue> = ts_names
        .iter()
        .map(|name| {
            let mut d = BTreeMap::new();
            d.insert("name".to_string(), BplistValue::String((*name).to_string()));
            BplistValue::Dict(d)
        })
        .collect();
    stream_dict.insert("timestampInfo".to_string(), BplistValue::Array(ts_items));

    let mut root = BTreeMap::new();
    root.insert(
        "streams".to_string(),
        BplistValue::Array(vec![BplistValue::Dict(stream_dict)]),
    );
    encode_bplist(&BplistValue::Dict(root))
}

fn encode_stream_teardown_plist(audio_conn_id: u64, video_conn_id: Option<u64>) -> Vec<u8> {
    let mut streams = Vec::with_capacity(if video_conn_id.is_some() { 2 } else { 1 });
    let mut audio_td = BTreeMap::new();
    audio_td.insert("streamID".to_string(), BplistValue::UInt(0));
    audio_td.insert(
        "streamConnectionID".to_string(),
        BplistValue::UInt(audio_conn_id),
    );
    audio_td.insert("type".to_string(), BplistValue::UInt(96));
    streams.push(BplistValue::Dict(audio_td));

    if let Some(vid_id) = video_conn_id {
        let mut video_td = BTreeMap::new();
        video_td.insert("streamID".to_string(), BplistValue::UInt(0));
        video_td.insert("streamConnectionID".to_string(), BplistValue::UInt(vid_id));
        video_td.insert("type".to_string(), BplistValue::UInt(110));
        streams.push(BplistValue::Dict(video_td));
    }

    let mut td_root = BTreeMap::new();
    td_root.insert("streams".to_string(), BplistValue::Array(streams));
    encode_bplist(&BplistValue::Dict(td_root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    #[allow(deprecated)]
    fn test_audio_setup_omits_asc_and_rotates_stream_conn_id_while_preserving_session_uri() {
        // 1. Verify `asc` (MPEG-4 AudioSpecificConfig for AAC) is omitted on all lossless formats
        for fmt in [
            RealtimeAudioFormat::Alac48kHz16BitStereo,
            RealtimeAudioFormat::Pcm48kHz16BitStereo,
            RealtimeAudioFormat::Alac44kHz16BitStereo,
        ] {
            for use_f59 in [true, false] {
                let raw =
                    encode_audio_setup_plist(777, &[0x11; 32], 54000, fmt, use_f59, true, true);
                let parsed = parse_bplist(&raw).expect("valid setup bplist");
                let sd = parsed
                    .as_dict()
                    .and_then(|d| d.get("streams"))
                    .and_then(BplistValue::as_array)
                    .and_then(|a| a.first())
                    .and_then(BplistValue::as_dict)
                    .expect("stream dict");
                assert!(
                    !sd.contains_key("asc"),
                    "lossless ALAC/LPCM SETUP must never include MPEG-4 AAC `asc`: {fmt:?}"
                );
            }
        }

        // 2. Verify sync `RtspSessionManager` rotates `streamConnectionID` on every non-200 Phase 2
        //    retry while keeping `rtsp://<host>/<rtsp_session_id>` identical from Phase 1 -> TEARDOWN!
        struct MockRtspPipe {
            rx: Cursor<Vec<u8>>,
            tx: Vec<u8>,
        }
        impl Read for MockRtspPipe {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.rx.read(buf)
            }
        }
        impl Write for MockRtspPipe {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.tx.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let ok_audio_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(96)),
                ("dataPort".to_string(), BplistValue::UInt(57002)),
                ("controlPort".to_string(), BplistValue::UInt(53466)),
            ]))]),
        )])));
        let mut canned = Vec::new();
        // CSeq 1: Phase 1 Control SETUP -> 200 OK
        canned.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n");
        // CSeq 2: Phase 2 Audio SETUP (48k ALAC, F59) -> 461
        canned.extend_from_slice(
            b"RTSP/1.0 461 Unsupported Transport\r\nCSeq: 2\r\nContent-Length: 0\r\n\r\n",
        );
        // CSeq 3: Phase 2 Audio SETUP (48k ALAC, legacy) -> 400
        canned
            .extend_from_slice(b"RTSP/1.0 400 Bad Request\r\nCSeq: 3\r\nContent-Length: 0\r\n\r\n");
        // CSeq 4: Phase 2 Audio SETUP (44.1k ALAC, F59) -> 200 OK
        canned.extend_from_slice(
            format!(
                "RTSP/1.0 200 OK\r\nCSeq: 4\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                ok_audio_body.len()
            )
            .as_bytes(),
        );
        canned.extend_from_slice(&ok_audio_body);
        // CSeq 5 & 6: Dual TEARDOWN -> 200 OK
        canned.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 5\r\nContent-Length: 0\r\n\r\n");
        canned.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 6\r\nContent-Length: 0\r\n\r\n");

        let pipe = MockRtspPipe {
            rx: Cursor::new(canned),
            tx: Vec::new(),
        };
        let mut mgr = RtspSessionManager::new(
            pipe,
            "02:AA:BB:CC:DD:01",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            7000,
            vec![0x42; 32],
        )
        .expect("new RtspSessionManager");
        mgr.set_preferred_audio_format(RealtimeAudioFormat::Alac48kHz16BitStereo);
        mgr.setup_control(Some(Ipv4Addr::new(192, 0, 2, 70)))
            .expect("Phase 1 control");
        mgr.setup_audio()
            .expect("Phase 2 audio fallback to 44.1 kHz");
        assert_eq!(
            mgr.negotiated_audio_codec(),
            RealtimeAudioFormat::Alac44kHz16BitStereo
        );
        mgr.teardown().expect("dual teardown");

        let mut dec = HttpByteDecoder::new();
        dec.feed(&mgr.client.get_ref().tx);
        let mut reqs = Vec::new();
        while let Some(m) = dec.next_message().expect("decode req") {
            reqs.push(m);
        }
        assert_eq!(reqs.len(), 6);
        let session_uri = reqs[0].uri.clone().expect("Phase 1 URI");
        for (idx, r) in reqs.iter().enumerate() {
            assert_eq!(
                r.uri.as_deref(),
                Some(session_uri.as_str()),
                "request #{idx} must keep original RTSP session URI intact"
            );
        }

        let conn_id_of = |body: &[u8]| -> u64 {
            parse_bplist(body)
                .expect("bplist")
                .as_dict()
                .and_then(|d| d.get("streams"))
                .and_then(BplistValue::as_array)
                .and_then(|a| a.first())
                .and_then(BplistValue::as_dict)
                .and_then(|s| s.get("streamConnectionID"))
                .and_then(BplistValue::as_u64)
                .expect("streamConnectionID")
        };
        let id1 = conn_id_of(&reqs[1].body);
        let id2 = conn_id_of(&reqs[2].body);
        let id3 = conn_id_of(&reqs[3].body);
        let td_id = conn_id_of(&reqs[4].body);
        assert_ne!(id1, id2, "retry #1 must rotate streamConnectionID");
        assert_ne!(id2, id3, "retry #2 must rotate streamConnectionID");
        assert_ne!(
            id1, id3,
            "all Phase 2 attempt streamConnectionIDs must be distinct"
        );
        assert_eq!(
            td_id, id3,
            "TEARDOWN #1 must reference the final negotiated streamConnectionID"
        );

        let phase1_name = parse_bplist(&reqs[0].body)
            .expect("Phase 1 bplist")
            .as_dict()
            .and_then(|d| d.get("name"))
            .and_then(BplistValue::as_str)
            .expect("Phase 1 sender name")
            .to_string();
        assert_eq!(phase1_name, "ThrowBeam");

        let sans_io_phase1 = encode_control_setup_plist(
            "02:AA:BB:CC:DD:01",
            "00000000-1111-2222-3333-444444444444",
            Some([192, 0, 2, 70]),
            true,
            0,
            true,
        );
        let sans_io_dict = parse_bplist(&sans_io_phase1)
            .expect("sans-I/O Phase 1 bplist")
            .as_dict()
            .expect("dict")
            .clone();
        assert_eq!(
            sans_io_dict.get("name").and_then(BplistValue::as_str),
            Some("ThrowBeam")
        );
        assert_eq!(
            sans_io_dict
                .get("timingProtocol")
                .and_then(BplistValue::as_str),
            Some("PTP")
        );
        assert!(sans_io_dict.contains_key("timingPeerInfo"));
        assert!(sans_io_dict.contains_key("timingPeerList"));
        assert!(!sans_io_dict.contains_key("timingPort"));

        let sans_io_ntp_phase1 = encode_control_setup_plist(
            "02:AA:BB:CC:DD:01",
            "00000000-1111-2222-3333-444444444444",
            Some([192, 0, 2, 70]),
            false,
            54321,
            true,
        );
        let ntp_dict = parse_bplist(&sans_io_ntp_phase1)
            .expect("sans-I/O NTP Phase 1 bplist")
            .as_dict()
            .expect("dict")
            .clone();
        assert_eq!(
            ntp_dict.get("timingProtocol").and_then(BplistValue::as_str),
            Some("NTP")
        );
        assert_eq!(
            ntp_dict.get("timingPort").and_then(BplistValue::as_u64),
            Some(54321)
        );
        assert!(!ntp_dict.contains_key("timingPeerInfo"));
        assert!(!ntp_dict.contains_key("timingPeerList"));
    }

    #[test]
    #[allow(deprecated)]
    fn test_sync_rtsp_session_manager_ntp_phase1_probe_and_ptp_fallback_options_guard() {
        use std::net::TcpListener;

        // Part 1: Real TCP+UDP loopback verifying sync `RtspSessionManager` answers `0xD2 -> 0xD3`
        // DURING Phase 1 Control `SETUP` before Phase 1 `200 OK` returns!
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut dec = HttpByteDecoder::new();
            let mut buf = [0u8; 4096];

            // CSeq 1: OPTIONS *
            loop {
                let n = sock.read(&mut buf).expect("read opt");
                dec.feed(&buf[..n]);
                if let Some(m) = dec.next_message().expect("parse opt") {
                    assert_eq!(m.method.as_deref(), Some("OPTIONS"));
                    sock.write_all(
                        b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nX-Apple-RequestReceivedTimestamp: 800000\r\nX-Apple-ProcessingTime: 1\r\nContent-Length: 0\r\n\r\n",
                    )
                    .expect("write opt 200");
                    break;
                }
            }

            // CSeq 2: Phase 1 Control SETUP ("NTP") -> probe client `timingPort` BEFORE replying 200 OK!
            loop {
                let n = sock.read(&mut buf).expect("read p1");
                dec.feed(&buf[..n]);
                if let Some(m) = dec.next_message().expect("parse p1") {
                    assert_eq!(m.method.as_deref(), Some("SETUP"));
                    let p1 = parse_bplist(&m.body).expect("p1 bplist");
                    let d = p1.as_dict().expect("p1 dict");
                    assert_eq!(
                        d.get("timingProtocol").and_then(BplistValue::as_str),
                        Some("NTP")
                    );
                    assert!(!d.contains_key("timingPeerInfo"));
                    assert!(!d.contains_key("timingPeerList"));
                    let tport = d
                        .get("timingPort")
                        .and_then(BplistValue::as_u64)
                        .expect("timingPort") as u16;
                    assert!(tport > 0);

                    let probe_udp = UdpSocket::bind("127.0.0.1:0").expect("bind probe udp");
                    probe_udp
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .expect("timeout");
                    let mut req = [0u8; 32];
                    req[0] = 0x80;
                    req[1] = 0xD2;
                    req[24..32].copy_from_slice(&0x83AA_7E80_9988_7766u64.to_be_bytes());
                    probe_udp
                        .send_to(&req, ("127.0.0.1", tport))
                        .expect("send phase1 0xD2");
                    let mut resp = [0u8; 64];
                    let (rn, _) = probe_udp.recv_from(&mut resp).expect("recv phase1 0xD3");
                    assert_eq!(rn, 32);
                    assert_eq!(resp[1], 0xD3);
                    assert_eq!(&resp[8..16], &req[24..32]);

                    sock.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Length: 0\r\n\r\n")
                        .expect("write p1 200");
                    break;
                }
            }
        });

        let cli_sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let mut mgr = RtspSessionManager::new(
            cli_sock,
            "02:AA:BB:CC:DD:01",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            vec![0x11; 32],
        )
        .expect("new mgr");
        mgr.set_timing_preference(TimingProtocolPreference::NtpWithPtpFallback);
        mgr.options().expect("options");
        mgr.setup_control(Some(Ipv4Addr::LOCALHOST))
            .expect("setup_control NTP");
        assert!(!mgr.negotiated_protocol_ptp());
        assert!(mgr.local_timing_port() > 0);
        assert!(mgr.ntp_timing_responses_sent() >= 1);
        assert!(mgr.clock().is_sender_master());
        srv.join().expect("join srv");
        drop(mgr);

        // Part 2: Phase 1 `"NTP"` rejected (`461`) -> falls back to `"PTP"` on same RTSP session URI,
        // and non-200 (`405`) on in-session `OPTIONS *` disables further probes without failing `/feedback`.
        struct CannedPipe {
            rx: Cursor<Vec<u8>>,
            tx: Vec<u8>,
        }
        impl Read for CannedPipe {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.rx.read(buf)
            }
        }
        impl Write for CannedPipe {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.tx.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut canned = Vec::new();
        // CSeq 1: OPTIONS * -> 200 OK
        canned.extend_from_slice(
            b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nX-Apple-RequestReceivedTimestamp: 900000\r\nX-Apple-ProcessingTime: 1\r\nContent-Length: 0\r\n\r\n",
        );
        // CSeq 2: Phase 1 SETUP ("NTP") -> 461 Unsupported Transport
        canned.extend_from_slice(
            b"RTSP/1.0 461 Unsupported Transport\r\nCSeq: 2\r\nContent-Length: 0\r\n\r\n",
        );
        // CSeq 3: Phase 1 SETUP ("PTP" retry) -> 200 OK
        canned.extend_from_slice(
            b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nX-Apple-RequestReceivedTimestamp: 900010\r\nX-Apple-ProcessingTime: 1\r\nContent-Length: 0\r\n\r\n",
        );
        // CSeq 4: POST /feedback #1 (no timestamp) -> 200 OK
        canned.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\nContent-Length: 0\r\n\r\n");
        // CSeq 5: POST /feedback #2 (no timestamp) -> 200 OK, triggers CSeq 6 in-session OPTIONS *
        canned.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 5\r\nContent-Length: 0\r\n\r\n");
        // CSeq 6: In-session OPTIONS * -> 405 Method Not Allowed (MUST NOT kill session!)
        canned.extend_from_slice(
            b"RTSP/1.0 405 Method Not Allowed\r\nCSeq: 6\r\nContent-Length: 0\r\n\r\n",
        );
        // CSeq 7 & 8: Subsequent POST /feedback #3 and #4 -> 200 OK (no more OPTIONS * sent!)
        canned.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 7\r\nContent-Length: 0\r\n\r\n");
        canned.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 8\r\nContent-Length: 0\r\n\r\n");

        let pipe = CannedPipe {
            rx: Cursor::new(canned),
            tx: Vec::new(),
        };
        let mut fb_mgr = RtspSessionManager::new(
            pipe,
            "02:AA:BB:CC:DD:01",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            7000,
            vec![0x22; 32],
        )
        .expect("new fb_mgr");
        fb_mgr.set_timing_preference(TimingProtocolPreference::NtpWithPtpFallback);
        fb_mgr.options().expect("options");
        fb_mgr
            .setup_control(Some(Ipv4Addr::new(192, 0, 2, 70)))
            .expect("Phase 1 NTP->PTP fallback");
        assert!(fb_mgr.negotiated_protocol_ptp());
        assert_eq!(fb_mgr.local_timing_port(), 0);
        assert!(!fb_mgr.clock().is_sender_master());
        assert!(fb_mgr.clock().is_anchored());
        assert!(fb_mgr.in_session_options_enabled());

        fb_mgr.send_feedback().expect("feedback 1");
        assert!(fb_mgr.in_session_options_enabled());
        fb_mgr
            .send_feedback()
            .expect("feedback 2 + non-fatal 405 OPTIONS *");
        assert!(
            !fb_mgr.in_session_options_enabled(),
            "non-200 on in-session OPTIONS * must disable further probes without failing send_feedback"
        );
        fb_mgr.send_feedback().expect("feedback 3");
        fb_mgr.send_feedback().expect("feedback 4");

        let mut dec = HttpByteDecoder::new();
        dec.feed(&fb_mgr.client.get_ref().tx);
        let mut sent = Vec::new();
        while let Some(m) = dec.next_message().expect("decode") {
            sent.push(m);
        }
        assert_eq!(sent.len(), 8);
        assert_eq!(
            sent[1].uri, sent[2].uri,
            "PTP fallback must keep same RTSP session URI"
        );
        assert_eq!(sent[5].method.as_deref(), Some("OPTIONS"));
        assert_eq!(sent[6].method.as_deref(), Some("POST"));
        assert_eq!(sent[7].method.as_deref(), Some("POST"));
    }

    #[test]
    fn test_pipelined_in_flight_options_and_feedback_never_corrupt_reprobe_or_dual_teardown() {
        use crate::airplay2::hap::derive_hap_control_keys;

        struct SeqRng(u64);
        impl RngSource for SeqRng {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CoreError> {
                for b in dest.iter_mut() {
                    self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                    *b = (self.0 >> 32) as u8;
                }
                Ok(())
            }
        }

        let secret = [0x5Au8; 32];
        let (c2s, s2c) = derive_hap_control_keys(&secret).expect("keys");
        let client_hap = HapCodec::new(&c2s, &s2c);
        let mut srv_hap = HapCodec::new(&s2c, &c2s);
        let mut srv_http = HttpByteDecoder::new();
        let clock = Arc::new(TimingClock::new(0, 0));
        let mut rng = SeqRng(1);

        let mut rtsp = RtspSignalingMachine::new(
            client_hap,
            secret.to_vec(),
            "AA:BB:CC:DD:EE:FF",
            "192.0.2.50:7000",
            true,
            Some([192, 0, 2, 70]),
            Arc::clone(&clock),
            &mut rng,
        )
        .expect("new rtsp");
        rtsp.set_timing_preference(TimingProtocolPreference::PtpOnly);

        fn decode_next_req(
            rtsp: &mut RtspSignalingMachine,
            srv_hap: &mut HapCodec,
            srv_http: &mut HttpByteDecoder,
            rng: &mut dyn RngSource,
        ) -> (String, u32) {
            while let Some(out) = rtsp.poll_output() {
                if let ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } = out
                {
                    srv_hap.feed_ciphertext(&bytes);
                    while let Some(plain) = srv_hap.poll_plaintext().expect("dec") {
                        srv_http.feed(&plain);
                    }
                    if let Some(msg) = srv_http.next_message().expect("http") {
                        let cseq: u32 = msg.header("cseq").expect("cseq").parse().expect("u32");
                        let method = msg.method.expect("method");
                        return (method, cseq);
                    }
                } else if let ProtocolOutput::BindUdp { channel } = out {
                    rtsp.handle_input(
                        100_000_000,
                        ProtocolInput::UdpBound {
                            channel,
                            local_port: 61234,
                        },
                        rng,
                    )
                    .expect("udp bound");
                }
            }
            panic!("expected outbound ControlTcp request");
        }

        fn send_resp(
            rtsp: &mut RtspSignalingMachine,
            srv_hap: &mut HapCodec,
            rng: &mut dyn RngSource,
            now_ns: TimestampNs,
            raw: &[u8],
        ) {
            let enc = srv_hap.encrypt_bytes(raw).expect("enc");
            rtsp.handle_input(
                now_ns,
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data: &enc,
                },
                rng,
            )
            .expect("feed resp");
        }

        // Drive through handshake into Streaming
        rtsp.start_at(0).expect("start");
        let (_, cseq1) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            2_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq1}\r\nX-Apple-RequestReceivedTimestamp: 500000\r\nX-Apple-ProcessingTime: 1\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        let (_, cseq2) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        let s1_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([
            ("eventPort".to_string(), BplistValue::UInt(50001)),
            ("skipRecord".to_string(), BplistValue::Bool(true)),
        ])));
        let mut s1_resp = format!(
            "RTSP/1.0 200 OK\r\nCSeq: {cseq2}\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            s1_body.len()
        )
        .into_bytes();
        s1_resp.extend_from_slice(&s1_body);
        send_resp(&mut rtsp, &mut srv_hap, &mut rng, 5_000_000, &s1_resp);

        let (_, cseq3) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        let s2_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(96)),
                ("dataPort".to_string(), BplistValue::UInt(57000)),
                ("controlPort".to_string(), BplistValue::UInt(57001)),
            ]))]),
        )])));
        let mut s2_resp = format!(
            "RTSP/1.0 200 OK\r\nCSeq: {cseq3}\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            s2_body.len()
        )
        .into_bytes();
        s2_resp.extend_from_slice(&s2_body);
        send_resp(&mut rtsp, &mut srv_hap, &mut rng, 8_000_000, &s2_resp);

        let (_, cseq4) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        let make_s3_resp = |cseq: u32, port: u64| -> Vec<u8> {
            let body = encode_bplist(&BplistValue::Dict(BTreeMap::from([(
                "streams".to_string(),
                BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                    ("type".to_string(), BplistValue::UInt(110)),
                    ("dataPort".to_string(), BplistValue::UInt(port)),
                ]))]),
            )])));
            let mut r = format!(
                "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(&body);
            r
        };
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            10_000_000,
            &make_s3_resp(cseq4, 50015),
        );

        let (_, cseq5) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            12_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq5}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        let (_, cseq6) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            14_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq6}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        assert!(rtsp.is_streaming());

        // 1. Trigger POST /feedback #1 (untimestamped -> schedules OPTIONS * probe), then leave
        //    OPTIONS * AND POST /feedback #2 in flight while `request_video_reprobe` sends SETUP!
        rtsp.handle_timeout(2_014_000_000, &mut rng).expect("fb1");
        let (m_fb1, cseq_fb1) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        assert_eq!(m_fb1, "POST");
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            2_016_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq_fb1}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );

        rtsp.handle_timeout(3_016_000_000, &mut rng).expect("opt1");
        let (m_opt1, cseq_opt1) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        assert_eq!(m_opt1, "OPTIONS");

        rtsp.handle_timeout(4_014_000_000, &mut rng).expect("fb2");
        let (m_fb2, cseq_fb2) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        assert_eq!(m_fb2, "POST");

        // Now cipher reprobe happens while BOTH `cseq_opt1` and `cseq_fb2` are still in flight!
        rtsp.advance_now_ns(4_020_000_000);
        rtsp.request_video_reprobe(&mut rng).expect("reprobe");
        let (m_reprobe, cseq_reprobe) =
            decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        assert_eq!(m_reprobe, "SETUP");

        // Deliver the 0-byte `OPTIONS *` and `POST /feedback` replies FIRST: MUST NOT fail `parse_bplist`!
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            4_022_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq_opt1}\r\nX-Apple-RequestReceivedTimestamp: 504020\r\nX-Apple-ProcessingTime: 1\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            4_024_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq_fb2}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        assert!(
            !rtsp.is_streaming(),
            "must still be waiting for actual SETUP reply"
        );

        // Now deliver the actual SETUP reply -> enters Streaming cleanly!
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            4_026_000_000,
            &make_s3_resp(cseq_reprobe, 50016),
        );
        assert!(rtsp.is_streaming());
        assert_eq!(rtsp.video_params().expect("vp").data_port, 50016);

        // 2. Now leave a `POST /feedback` in flight when `start_teardown()` sends `TEARDOWN` #1:
        //    the `/feedback` reply MUST NOT prematurely advance `TeardownStreamsSent` or close `ControlTcp`!
        rtsp.handle_timeout(6_026_000_000, &mut rng).expect("fb3");
        let (m_fb3, cseq_fb3) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        assert_eq!(m_fb3, "POST");

        rtsp.advance_now_ns(6_030_000_000);
        rtsp.start_teardown().expect("start teardown");
        let (m_td1, cseq_td1) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        assert_eq!(m_td1, "TEARDOWN");

        // Deliver in-flight `/feedback` 200 OK first -> must stay in `TeardownStreamsSent`!
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            6_032_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq_fb3}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        assert_eq!(rtsp.state(), &RtspSignalingState::TeardownStreamsSent);
        assert!(
            rtsp.poll_output().is_none(),
            "must NOT emit TEARDOWN #2 yet"
        );

        // Deliver `TEARDOWN` #1 200 OK -> sends `TEARDOWN` #2 and enters `TeardownSessionSent`!
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            6_035_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq_td1}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        assert_eq!(rtsp.state(), &RtspSignalingState::TeardownSessionSent);
        let (m_td2, cseq_td2) = decode_next_req(&mut rtsp, &mut srv_hap, &mut srv_http, &mut rng);
        assert_eq!(m_td2, "TEARDOWN");
        assert!(
            !rtsp.is_closed(),
            "ControlTcp must stay open until TEARDOWN #2 is acknowledged"
        );

        // Deliver `TEARDOWN` #2 200 OK -> closes ControlTcp and emits Torndown!
        send_resp(
            &mut rtsp,
            &mut srv_hap,
            &mut rng,
            6_038_000_000,
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq_td2}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        );
        assert!(rtsp.is_closed());
    }

    #[test]
    #[allow(deprecated)]
    fn test_sync_rtsp_setup_control_parses_remote_timing_port_and_sends_hole_punch() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let tcp_port = listener.local_addr().expect("tcp addr").port();

        let receiver_timing_udp = UdpSocket::bind("127.0.0.1:0").expect("bind receiver timingPort");
        receiver_timing_udp
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("read timeout");
        let receiver_timing_port = receiver_timing_udp.local_addr().expect("udp addr").port();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut dec = HttpByteDecoder::new();
            let mut buf = [0u8; 4096];

            // CSeq 1: OPTIONS *
            loop {
                let n = sock.read(&mut buf).expect("read opt");
                dec.feed(&buf[..n]);
                if dec.next_message().expect("parse opt").is_some() {
                    sock.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n")
                        .expect("write opt 200");
                    break;
                }
            }

            // CSeq 2: Phase 1 Control SETUP ("NTP") -> reply 200 OK advertising `timingPort`
            loop {
                let n = sock.read(&mut buf).expect("read p1");
                dec.feed(&buf[..n]);
                if dec.next_message().expect("parse p1").is_some() {
                    let body = encode_bplist(&BplistValue::Dict(BTreeMap::from([
                        (
                            "timingPort".to_string(),
                            BplistValue::UInt(u64::from(receiver_timing_port)),
                        ),
                        ("skipRecord".to_string(), BplistValue::Bool(false)),
                    ])));
                    let hdr = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    sock.write_all(hdr.as_bytes()).expect("write hdr");
                    sock.write_all(&body).expect("write body");
                    break;
                }
            }
        });

        let cli = TcpStream::connect(("127.0.0.1", tcp_port)).expect("connect");
        let mut mgr = RtspSessionManager::new(
            cli,
            "02:AA:BB:CC:DD:02",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            tcp_port,
            vec![0x33; 32],
        )
        .expect("new mgr");
        mgr.set_timing_preference(TimingProtocolPreference::NtpWithPtpFallback);
        mgr.options().expect("options");
        mgr.setup_control(Some(Ipv4Addr::LOCALHOST))
            .expect("setup_control NTP");
        assert_eq!(mgr.remote_timing_port(), receiver_timing_port);

        let mut punch_buf = [0u8; 64];
        let (n, src) = receiver_timing_udp
            .recv_from(&mut punch_buf)
            .expect("recv sync 0xD2 hole-punch");
        assert_eq!(n, NTP_TIMING_PACKET_LEN);
        assert_eq!(src.port(), mgr.local_timing_port());
        assert_eq!(&punch_buf[0..4], &[0x80, 0xD2, 0x00, 0x07]);
        assert!(punch_buf[4..24].iter().all(|&b| b == 0));

        srv.join().expect("join srv");
        drop(mgr);
    }

    #[test]
    #[allow(deprecated)]
    fn test_explicit_ptp_response_with_timing_port_and_deferred_clock_id_stays_ptp() {
        use crate::airplay2::hap::derive_hap_control_keys;
        use std::net::TcpListener;

        // 1. Direct predicate matrix
        assert!(!is_receiver_forced_ntp_downgrade(
            true,
            TimingProtocolPreference::PtpWithNtpFallback,
            Some("PTP"),
            53_500,
            false,
            false
        ));
        assert!(!is_receiver_forced_ntp_downgrade(
            true,
            TimingProtocolPreference::PtpWithNtpFallback,
            Some("ptp"),
            53_500,
            false,
            false
        ));
        assert!(is_receiver_forced_ntp_downgrade(
            true,
            TimingProtocolPreference::PtpWithNtpFallback,
            Some("NTP"),
            0,
            false,
            false
        ));
        assert!(is_receiver_forced_ntp_downgrade(
            true,
            TimingProtocolPreference::PtpWithNtpFallback,
            None,
            53_500,
            false,
            false
        ));

        // 2. Sans-I/O RtspSignalingMachine: explicit "timingProtocol": "PTP" + timingPort > 0
        //    without timingPeerInfo/timingPeerList (deferred ClockID) must NOT downgrade to NTP.
        let secret = [0x4Cu8; 32];
        let (c2s, s2c) = derive_hap_control_keys(&secret).expect("keys");
        let client_hap = HapCodec::new(&c2s, &s2c);
        let mut srv_hap = HapCodec::new(&s2c, &c2s);
        let mut srv_http = HttpByteDecoder::new();
        let clock = Arc::new(TimingClock::new(0, 0));
        let mut rng = crate::sans_io::DeterministicRng::new(7);

        let mut rtsp = RtspSignalingMachine::new(
            client_hap,
            secret.to_vec(),
            "02:AA:BB:CC:DD:77",
            "192.0.2.50:7000",
            true,
            Some([192, 0, 2, 70]),
            Arc::clone(&clock),
            &mut rng,
        )
        .expect("new rtsp");
        rtsp.set_timing_preference(TimingProtocolPreference::PtpWithNtpFallback);
        rtsp.start_at(0).expect("start");

        // Drain OPTIONS * and reply 200 OK
        fn read_next_cseq(
            rtsp: &mut RtspSignalingMachine,
            srv_hap: &mut HapCodec,
            srv_http: &mut HttpByteDecoder,
        ) -> u32 {
            while let Some(out) = rtsp.poll_output() {
                if let ProtocolOutput::SendTcp {
                    channel: ChannelId::ControlTcp,
                    bytes,
                } = out
                {
                    srv_hap.feed_ciphertext(&bytes);
                    while let Some(plain) = srv_hap.poll_plaintext().expect("dec") {
                        srv_http.feed(&plain);
                    }
                    if let Some(msg) = srv_http.next_message().expect("http") {
                        return msg.header("cseq").expect("cseq").parse().expect("u32");
                    }
                }
            }
            panic!("expected ControlTcp request");
        }

        let cseq_opt = read_next_cseq(&mut rtsp, &mut srv_hap, &mut srv_http);
        let opt_ok = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq_opt}\r\nContent-Length: 0\r\n\r\n");
        let opt_enc = srv_hap.encrypt_bytes(opt_ok.as_bytes()).expect("enc opt");
        rtsp.handle_input(
            2_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &opt_enc,
            },
            &mut rng,
        )
        .expect("feed opt ok");

        // Phase 1 Control SETUP: reply explicitly with timingProtocol="PTP" + timingPort=53500
        // and omit timingPeerInfo/timingPeerList (ClockID deferred to EventTcp).
        let cseq_p1 = read_next_cseq(&mut rtsp, &mut srv_hap, &mut srv_http);
        let p1_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([
            ("eventPort".to_string(), BplistValue::UInt(50001)),
            (
                "timingProtocol".to_string(),
                BplistValue::String("PTP".to_string()),
            ),
            ("timingPort".to_string(), BplistValue::UInt(53_500)),
        ])));
        let mut p1_raw = format!(
            "RTSP/1.0 200 OK\r\nCSeq: {cseq_p1}\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            p1_body.len()
        )
        .into_bytes();
        p1_raw.extend_from_slice(&p1_body);
        let p1_enc = srv_hap.encrypt_bytes(&p1_raw).expect("enc p1");
        rtsp.handle_input(
            5_000_000,
            ProtocolInput::TcpBytes {
                channel: ChannelId::ControlTcp,
                data: &p1_enc,
            },
            &mut rng,
        )
        .expect("feed p1 ok");

        assert!(
            rtsp.ptp_negotiation_info().0,
            "explicit timingProtocol=PTP with timingPort>0 and deferred ClockID must stay PTP"
        );
        assert_eq!(rtsp.active_timing_protocol(), Some(TimingProtocol::Ptp));
        assert_eq!(rtsp.timing_fallback_reason(), None);
        assert!(!clock.is_sender_master());

        // 3. Sync RtspSessionManager: identical Phase 1 reply must also stay PTP.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind sync listener");
        let tcp_port = listener.local_addr().expect("addr").port();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut dec = HttpByteDecoder::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = sock.read(&mut buf).expect("read opt");
                dec.feed(&buf[..n]);
                if dec.next_message().expect("opt").is_some() {
                    sock.write_all(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n")
                        .expect("opt ok");
                    break;
                }
            }
            loop {
                let n = sock.read(&mut buf).expect("read p1");
                dec.feed(&buf[..n]);
                if dec.next_message().expect("p1").is_some() {
                    let body = encode_bplist(&BplistValue::Dict(BTreeMap::from([
                        (
                            "timingProtocol".to_string(),
                            BplistValue::String("PTP".to_string()),
                        ),
                        ("timingPort".to_string(), BplistValue::UInt(53_500)),
                    ])));
                    let hdr = format!(
                        "RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    sock.write_all(hdr.as_bytes()).expect("write hdr");
                    sock.write_all(&body).expect("write body");
                    break;
                }
            }
        });
        let cli = TcpStream::connect(("127.0.0.1", tcp_port)).expect("connect");
        let mut mgr = RtspSessionManager::new(
            cli,
            "02:AA:BB:CC:DD:78",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            tcp_port,
            vec![0x33; 32],
        )
        .expect("new mgr");
        mgr.set_timing_preference(TimingProtocolPreference::PtpWithNtpFallback);
        mgr.options().expect("options");
        mgr.setup_control(Some(Ipv4Addr::LOCALHOST))
            .expect("setup_control");
        assert!(mgr.negotiated_protocol_ptp());
        assert_eq!(mgr.active_timing_protocol(), Some(TimingProtocol::Ptp));
        assert_eq!(mgr.timing_fallback_reason(), None);
        srv.join().expect("join sync srv");
        drop(mgr);
    }

    #[test]
    #[allow(deprecated)]
    fn test_rtsp_security_hardening_short_secret_ports_event_cseq_and_redacted_debug() {
        use crate::airplay2::hap::derive_hap_event_keys;
        use crate::sans_io::DeterministicRng;
        use std::io::Cursor;

        let clock = Arc::new(TimingClock::new(0, 0));
        let mut rng = DeterministicRng::new(0x5EC0_0001);

        // 1. Short shared_secret (< 32 bytes) rejected in both RtspSessionManager and RtspSignalingMachine.
        for short_len in [0usize, 16, 31] {
            let hap = HapCodec::new(&[1u8; 32], &[2u8; 32]);
            assert!(matches!(
                RtspSignalingMachine::new(
                    hap,
                    vec![0xAA; short_len],
                    "02:AA:BB:CC:DD:01",
                    "127.0.0.1:7000",
                    false,
                    None,
                    Arc::clone(&clock),
                    &mut rng,
                ),
                Err(CoreError::Crypto(_))
            ));
            let res_mgr = RtspSessionManager::new(
                Cursor::new(Vec::<u8>::new()),
                "02:AA:BB:CC:DD:01",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                7000,
                vec![0xAA; short_len],
            );
            assert!(matches!(res_mgr, Err(CoreError::Crypto(_))));
        }

        // 2. Out-of-range u64 ports (> u16::MAX) rejected instead of truncating via `as u16`.
        let bad_audio_plist = BplistValue::Dict(BTreeMap::from([(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(96)),
                ("dataPort".to_string(), BplistValue::UInt(70_000)),
                ("controlPort".to_string(), BplistValue::UInt(5000)),
            ]))]),
        )]));
        assert!(matches!(
            extract_audio_ports_from_bplist(&bad_audio_plist),
            Err(CoreError::ProtocolParse(_))
        ));
        let bad_video_plist = BplistValue::Dict(BTreeMap::from([(
            "streams".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(110)),
                ("dataPort".to_string(), BplistValue::UInt(65_536)),
            ]))]),
        )]));
        assert!(matches!(
            extract_video_data_port(&bad_video_plist),
            Err(CoreError::ProtocolParse(_))
        ));

        // 3. run_event_read_loop rejects Transfer-Encoding, duplicate Content-Length, oversized
        //    Content-Length (>4 MiB), and non-numeric / CRLF-injected CSeq without writing any reply.
        struct MemRw {
            rx: Cursor<Vec<u8>>,
            tx: Vec<u8>,
        }
        impl Read for MemRw {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.rx.read(buf)
            }
        }
        impl Write for MemRw {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.tx.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        for bad_event in [
            b"POST /event RTSP/1.0\r\nCSeq: 1\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            b"POST /event RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
                .as_slice(),
            b"POST /event RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 9999999\r\n\r\n".as_slice(),
            b"POST /event RTSP/1.0\r\nCSeq: 1 evil\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"POST /event RTSP/1.0\r\nCSeq: 12345678901\r\nContent-Length: 0\r\n\r\n".as_slice(),
        ] {
            let mut io = MemRw {
                rx: Cursor::new(bad_event.to_vec()),
                tx: Vec::new(),
            };
            run_event_read_loop(&mut io, &clock, &stop);
            assert!(
                io.tx.is_empty(),
                "malicious event request must produce no reply, got: {:?}",
                String::from_utf8_lossy(&io.tx)
            );
        }

        // 4. RtspSignalingMachine EventTcp enforces unconditional HAP encryption and strict numeric CSeq.
        let secret = vec![0x77u8; 32];
        let hap_ctrl = HapCodec::from_control_secret(&secret).expect("hap ctrl");
        let mut rtsp = RtspSignalingMachine::new(
            hap_ctrl,
            secret.clone(),
            "02:AA:BB:CC:DD:01",
            "127.0.0.1:7000",
            true,
            None,
            Arc::clone(&clock),
            &mut rng,
        )
        .expect("new rtsp");
        // Plaintext bytes on EventTcp must fail HAP decryption (no plaintext fallback!).
        assert!(rtsp
            .on_event_tcp_bytes(b"POST /event RTSP/1.0\r\nCSeq: 1\r\nContent-Length: 0\r\n\r\n")
            .is_err());

        // HAP-encrypted EventTcp message with non-numeric CSeq must fail validation.
        let (ev_cli_w, ev_cli_r) = derive_hap_event_keys(&secret).expect("event keys");
        let mut srv_ev_hap = HapCodec::new(&ev_cli_r, &ev_cli_w);
        let enc_bad_cseq = srv_ev_hap
            .encrypt_bytes(b"POST /event RTSP/1.0\r\nCSeq: abc\r\nContent-Length: 0\r\n\r\n")
            .expect("enc bad cseq");
        let hap_ctrl2 = HapCodec::from_control_secret(&secret).expect("hap ctrl 2");
        let mut rtsp2 = RtspSignalingMachine::new(
            hap_ctrl2,
            secret,
            "02:AA:BB:CC:DD:01",
            "127.0.0.1:7000",
            true,
            None,
            clock,
            &mut rng,
        )
        .expect("new rtsp 2");
        assert!(matches!(
            rtsp2.on_event_tcp_bytes(&enc_bad_cseq),
            Err(CoreError::ProtocolParse(_))
        ));

        // 5. Redacted Debug on AudioSessionParams, VideoSessionParams, SansIoAudioParams,
        //    and RtspSignalingState::SetupAudioSent.
        let ap = AudioSessionParams {
            data_port: 5000,
            control_port: 5001,
            local_control_port: 5002,
            audio_key: [0xDE; 32],
            audio_format: RealtimeAudioFormat::Alac48kHz16BitStereo,
            redundant_audio: true,
            arrival_to_render_latency_ms: Some(108),
            local_control_socket: None,
        };
        let ap_dbg = format!("{ap:?}");
        assert!(ap_dbg.contains("[REDACTED]") && !ap_dbg.contains("222"));

        let vp = VideoSessionParams {
            data_port: 7100,
            stream_conn_id: 42,
            session_key: [0xAD; 32],
            session_iv: [0xBE; 16],
        };
        let vp_dbg = format!("{vp:?}");
        assert!(
            vp_dbg.contains("[REDACTED]") && !vp_dbg.contains("173") && !vp_dbg.contains("190")
        );

        let sap = SansIoAudioParams {
            data_port: 5000,
            control_port: 5001,
            local_control_port: 5002,
            audio_key: [0xEF; 32],
            audio_format: RealtimeAudioFormat::Alac48kHz16BitStereo,
            redundant_audio: true,
            arrival_to_render_latency_ms: Some(108),
        };
        let sap_dbg = format!("{sap:?}");
        assert!(sap_dbg.contains("[REDACTED]") && !sap_dbg.contains("239"));

        let state_dbg = format!(
            "{:?}",
            RtspSignalingState::SetupAudioSent {
                audio_format: RealtimeAudioFormat::Alac48kHz16BitStereo,
                used_feature_59: true,
                local_ctrl_port: 5002,
                audio_key: [0xCE; 32],
            }
        );
        assert!(state_dbg.contains("[REDACTED]") && !state_dbg.contains("206"));
    }

    #[test]
    fn test_implicit_ntp_downgrade_in_200_rebinds_timing_udp_and_resends_ntp_setup() {
        use crate::airplay2::hap::derive_hap_control_keys;
        use crate::sans_io::DeterministicRng;

        let shared = vec![0x44u8; 32];
        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("ctrl keys");

        // Exercise BOTH sub-cases:
        //  (a) receiver accepts follow-up Phase 1 NTP SETUP (standard AirPlay 2 / LG webOS)
        //  (b) quirky receiver rejects duplicate Phase 1 SETUP with 400 -> still keeps bound
        //      TimingUdp, emits outbound 0xD2 hole-punch to remote timingPort, and proceeds cleanly.
        for accept_followup_ntp in [true, false] {
            let clock = Arc::new(TimingClock::new(0, 0));
            let mut rng = DeterministicRng::new(0x1B00_0001 + u64::from(accept_followup_ntp));
            let mut rtsp = RtspSignalingMachine::new(
                HapCodec::new(&c2s, &s2c),
                shared.clone(),
                "02:AA:BB:CC:DD:01",
                "127.0.0.1:7000",
                true,
                Some([192, 0, 2, 10]),
                Arc::clone(&clock),
                &mut rng,
            )
            .expect("new rtsp");
            rtsp.set_timing_preference(TimingProtocolPreference::PtpWithNtpFallback);

            let mut srv_hap = HapCodec::new(&s2c, &c2s);
            let mut srv_http = HttpByteDecoder::new();
            let mut now_ns: TimestampNs = 1_000_000_000;

            let feed_server_resp = |rtsp: &mut RtspSignalingMachine,
                                    srv_hap: &mut HapCodec,
                                    now_ns: TimestampNs,
                                    status: u16,
                                    cseq: &str,
                                    body: &[u8],
                                    rng: &mut DeterministicRng| {
                let mut raw = format!(
                    "RTSP/1.0 {status} OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                raw.extend_from_slice(body);
                let enc = srv_hap.encrypt_bytes(&raw).expect("enc resp");
                rtsp.handle_input(
                    now_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &enc,
                    },
                    rng,
                )
                .expect("feed resp");
            };

            rtsp.start().expect("start");
            let ProtocolOutput::SendTcp {
                bytes: opt_wire, ..
            } = rtsp.poll_output().expect("OPTIONS")
            else {
                panic!("expected OPTIONS");
            };
            srv_hap.feed_ciphertext(&opt_wire);
            while let Some(pt) = srv_hap.poll_plaintext().expect("pt") {
                srv_http.feed(&pt);
            }
            let opt_req = srv_http.next_message().expect("opt").expect("opt msg");
            let opt_cseq = opt_req.header("cseq").unwrap_or("1").to_string();
            now_ns += 5_000_000;
            feed_server_resp(
                &mut rtsp,
                &mut srv_hap,
                now_ns,
                200,
                &opt_cseq,
                &[],
                &mut rng,
            );

            // Phase 1 PTP SETUP sent -> receiver replies 200 OK with implicit NTP downgrade
            let ProtocolOutput::SendTcp { bytes: p1_wire, .. } =
                rtsp.poll_output().expect("Phase 1 PTP SETUP")
            else {
                panic!("expected Phase 1 PTP SETUP");
            };
            srv_hap.feed_ciphertext(&p1_wire);
            while let Some(pt) = srv_hap.poll_plaintext().expect("pt") {
                srv_http.feed(&pt);
            }
            let p1_req = srv_http.next_message().expect("p1").expect("p1 msg");
            let p1_cseq = p1_req.header("cseq").unwrap_or("2").to_string();
            let p1_dict = parse_bplist(&p1_req.body).expect("p1 bplist");
            assert_eq!(
                p1_dict
                    .as_dict()
                    .and_then(|d| d.get("timingProtocol"))
                    .and_then(BplistValue::as_str),
                Some("PTP")
            );

            let implicit_ntp_body = encode_bplist(&BplistValue::Dict(BTreeMap::from([
                ("eventPort".to_string(), BplistValue::UInt(7011)),
                (
                    "timingProtocol".to_string(),
                    BplistValue::String("NTP".to_string()),
                ),
                ("timingPort".to_string(), BplistValue::UInt(7010)),
            ])));
            now_ns += 5_000_000;
            feed_server_resp(
                &mut rtsp,
                &mut srv_hap,
                now_ns,
                200,
                &p1_cseq,
                &implicit_ntp_body,
                &mut rng,
            );

            // Must transition to WaitingTimingUdpBind and request BindUdp(TimingUdp) BEFORE AudioControlUdp!
            assert!(matches!(
                rtsp.state(),
                RtspSignalingState::WaitingTimingUdpBind { is_fallback: true }
            ));
            assert_eq!(
                rtsp.poll_output(),
                Some(ProtocolOutput::BindUdp {
                    channel: ChannelId::TimingUdp
                })
            );
            assert!(rtsp.poll_output().is_none());

            // Bind TimingUdp -> must re-send Phase 1 Control SETUP with timingProtocol="NTP" & timingPort=45678
            now_ns += 5_000_000;
            rtsp.handle_input(
                now_ns,
                ProtocolInput::UdpBound {
                    channel: ChannelId::TimingUdp,
                    local_port: 45_678,
                },
                &mut rng,
            )
            .expect("bind TimingUdp");
            let ProtocolOutput::SendTcp {
                bytes: p1_ntp_wire, ..
            } = rtsp.poll_output().expect("Phase 1 NTP retry SETUP")
            else {
                panic!("expected Phase 1 NTP retry SETUP");
            };
            srv_hap.feed_ciphertext(&p1_ntp_wire);
            while let Some(pt) = srv_hap.poll_plaintext().expect("pt") {
                srv_http.feed(&pt);
            }
            let p1_ntp_req = srv_http
                .next_message()
                .expect("p1 ntp")
                .expect("p1 ntp msg");
            let p1_ntp_cseq = p1_ntp_req.header("cseq").unwrap_or("3").to_string();
            let p1_ntp_dict = parse_bplist(&p1_ntp_req.body).expect("p1 ntp bplist");
            assert_eq!(
                p1_ntp_dict
                    .as_dict()
                    .and_then(|d| d.get("timingProtocol"))
                    .and_then(BplistValue::as_str),
                Some("NTP")
            );
            assert_eq!(
                p1_ntp_dict
                    .as_dict()
                    .and_then(|d| d.get("timingPort"))
                    .and_then(BplistValue::as_u64),
                Some(45_678)
            );

            now_ns += 5_000_000;
            if accept_followup_ntp {
                feed_server_resp(
                    &mut rtsp,
                    &mut srv_hap,
                    now_ns,
                    200,
                    &p1_ntp_cseq,
                    &implicit_ntp_body,
                    &mut rng,
                );
            } else {
                feed_server_resp(
                    &mut rtsp,
                    &mut srv_hap,
                    now_ns,
                    400,
                    &p1_ntp_cseq,
                    &[],
                    &mut rng,
                );
            }

            // Both paths must end in NTP mode with local_timing_port=45678, outbound 0xD2 hole-punch
            // to remote timingPort=7010, EventTcp connect, and WaitingAudioControlUdpBind!
            assert_eq!(rtsp.active_timing_protocol(), Some(TimingProtocol::Ntp));
            assert_eq!(
                rtsp.timing_fallback_reason(),
                Some(TimingFallbackReason::ReceiverRejectedPtpSetup { status: 200 })
            );
            assert_eq!(rtsp.local_timing_port(), 45_678);
            assert_eq!(rtsp.remote_timing_port(), 7010);
            assert!(clock.is_sender_master());
            assert_eq!(
                rtsp.state(),
                &RtspSignalingState::WaitingAudioControlUdpBind
            );

            let mut saw_punch = false;
            let mut saw_event_connect = false;
            let mut saw_audio_ctrl_bind = false;
            while let Some(out) = rtsp.poll_output() {
                match out {
                    ProtocolOutput::SendUdp {
                        channel: ChannelId::TimingUdp,
                        port: 7010,
                        bytes,
                    } => {
                        assert_eq!(bytes.len(), NTP_TIMING_PACKET_LEN);
                        assert_eq!(bytes[1], 0xD2);
                        saw_punch = true;
                    }
                    ProtocolOutput::ConnectTcp {
                        channel: ChannelId::EventTcp,
                        port: 7011,
                    } => saw_event_connect = true,
                    ProtocolOutput::BindUdp {
                        channel: ChannelId::AudioControlUdp,
                    } => saw_audio_ctrl_bind = true,
                    _ => {}
                }
            }
            assert!(
                saw_punch,
                "must emit outbound 0xD2 hole-punch (accept={accept_followup_ntp})"
            );
            assert!(saw_event_connect);
            assert!(saw_audio_ctrl_bind);
        }
    }

    #[test]
    fn test_extract_arrival_to_render_latency_ms_variants() {
        let make_stream_plist = |val: BplistValue| {
            BplistValue::Dict(BTreeMap::from([(
                "streams".to_string(),
                BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                    ("type".to_string(), BplistValue::UInt(96)),
                    ("arrivalToRenderLatencyMs".to_string(), val),
                ]))]),
            )]))
        };

        assert_eq!(
            extract_arrival_to_render_latency_ms(&make_stream_plist(BplistValue::UInt(108))),
            Some(108)
        );
        assert_eq!(
            extract_arrival_to_render_latency_ms(&make_stream_plist(BplistValue::UInt(27))),
            Some(27)
        );
        assert_eq!(
            extract_arrival_to_render_latency_ms(&make_stream_plist(BplistValue::Int(70))),
            Some(70)
        );
        assert_eq!(
            extract_arrival_to_render_latency_ms(&make_stream_plist(BplistValue::Real(107.2))),
            Some(108)
        );
        assert_eq!(
            extract_arrival_to_render_latency_ms(&make_stream_plist(BplistValue::UInt(9_999))),
            Some(2_000)
        );
        assert_eq!(
            extract_arrival_to_render_latency_ms(&make_stream_plist(BplistValue::Int(-5))),
            None
        );
        assert_eq!(
            extract_arrival_to_render_latency_ms(&BplistValue::Dict(BTreeMap::from([(
                "arrivalToRenderLatencyMs".to_string(),
                BplistValue::UInt(95),
            )]))),
            Some(95)
        );
        assert_eq!(
            extract_arrival_to_render_latency_ms(&BplistValue::Dict(BTreeMap::new())),
            None
        );
    }
}
