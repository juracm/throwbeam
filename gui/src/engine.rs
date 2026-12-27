// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use throwbeam_core::airplay2::{
    can_fallback_to_ntp, recommended_auth_strategy_with_policy, SessionStreamMode,
    TimingFallbackReason, TimingProtocol,
};
use throwbeam_core::{
    best_effort_teardown, can_fallback_to_ptp, consume_notify_permit, is_handshake_timeout_error,
    is_identity_verification_mismatch_error, probe_direct_ip_async, sanitize_dmap_string,
    AdaptiveBitrateController, AdaptiveBitrateSample, AdaptiveBitrateState, AirPlay2Auth,
    AirPlay2Session, AirPlay2SessionConfig, AudioFormat, AudioFrame, AudioIsolationTarget,
    CaptureTargetMode, ClientStepWake, CongestionLevel, CoreError, CredentialVault,
    DeviceCredential, DiscoveredDevice, FramePoolRingBuffer, HandshakeBudget, HandshakeTimeouts,
    MirrorCipherMode, NowPlayingMetadata, OsRng, ProtocolInput, RealtimeAudioFormat,
    SansIoProtocol, SessionAuthMode, SessionEvent, SinkTransportStats, StreamQualityPreset,
    TimingMode, TimingProtocolPreference, TokioAirPlay2Client, ZeroCopyRingBuffer,
    CANCEL_CONNECTING_TEARDOWN_TIMEOUT, MIME_IMAGE_PNG,
};
use throwbeam_linux::pw_audio::{PipeWireAudioCapture, StandaloneAudioCaptureConfig};
use throwbeam_linux::{
    EncoderPreference, EngineTelemetry, EngineTelemetrySnapshot, LinuxCastPipeline,
    LinuxCastPipelineConfig, LinuxCodecBackend, MonotonicClockBase, MprisWatcher, NowPlayingUpdate,
    ScreenLockEvent, ScreenLockMonitor, SessionInhibitGuard, WifiLinkMetrics,
    DEFAULT_INHIBIT_REASON,
};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::tray::{friendly_device_name, CaptureModeChoice};

/// Lifecycle state of the background casting engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionPhase {
    Idle,
    WaitingPortal,
    Connecting,
    WaitingPin { device_name: String },
    Streaming,
    Stopping,
    Error(String),
}

/// Structured, locale-friendly status notice emitted by session privacy/security guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusNotice {
    /// Video casting was automatically stopped because the desktop lock screen activated.
    StoppedOnScreenLock,
    /// Stored Ed25519 receiver identity failed `Pair-Verify` (silent downgrade refused).
    IdentityMismatch {
        device_id: String,
        endpoint_alias: String,
        device_name: String,
    },
    /// User explicitly removed stored credentials for a paired receiver.
    ReceiverForgotten { device_name: String },
    /// Removing stored credentials for a paired receiver failed (e.g., vault inaccessible).
    ForgetReceiverFailed { device_name: String },
}

/// Snapshot of session metadata + lock-free telemetry polled at 4 Hz by the ThrowBeam Control Sheet.
#[derive(Debug, Clone)]
pub struct InspectorSnapshot {
    pub(crate) meta_generation: u64,
    pub phase: SessionPhase,
    pub active_device_id: Option<String>,
    pub target_name: String,
    pub active_mode: CaptureModeChoice,
    pub quality_preset: StreamQualityPreset,
    pub current_bitrate_bps: u32,
    pub target_bitrate_bps: u32,
    pub abr_congestion_level: CongestionLevel,
    pub abr_adjustments_count: u64,
    pub audio_only: bool,
    pub backend: Option<LinuxCodecBackend>,
    pub encoder_label: String,
    pub video_cipher: Option<MirrorCipherMode>,
    /// Active HAP authentication posture (`VerifiedEd25519` vs `TransientPin3939`).
    pub auth_mode: Option<SessionAuthMode>,
    pub timing_mode: Option<TimingMode>,
    pub timing_protocol: Option<TimingProtocol>,
    pub timing_fallback_reason: Option<TimingFallbackReason>,
    pub clock_id: u64,
    pub fps: u32,
    pub audio_format: Option<RealtimeAudioFormat>,
    pub audio_gain_boost: bool,
    /// Active PipeWire global `node.id` of `throwbeam_virtual_sink` while streaming (`None` when idle).
    pub node_id: Option<u32>,
    pub audio_label: String,
    /// Compact sanitized MPRIS "Now Playing" line (`Artist — Title`) during Audio-Only streaming.
    pub now_playing_line: Option<String>,
    /// Optional structured security/privacy notice (e.g. lock-screen stop or identity mismatch).
    pub status_notice: Option<StatusNotice>,
    pub telemetry: EngineTelemetrySnapshot,
}

impl Default for InspectorSnapshot {
    fn default() -> Self {
        Self {
            meta_generation: 0,
            phase: SessionPhase::Idle,
            active_device_id: None,
            target_name: "None".to_string(),
            active_mode: CaptureModeChoice::PrimaryMonitor,
            quality_preset: StreamQualityPreset::Auto,
            current_bitrate_bps: 0,
            target_bitrate_bps: 0,
            abr_congestion_level: CongestionLevel::None,
            abr_adjustments_count: 0,
            audio_only: false,
            backend: None,
            encoder_label: "Standby".to_string(),
            video_cipher: None,
            auth_mode: None,
            timing_mode: None,
            timing_protocol: None,
            timing_fallback_reason: None,
            clock_id: 0,
            fps: 60,
            audio_format: None,
            audio_gain_boost: false,
            node_id: None,
            audio_label: "System Audio".to_string(),
            now_playing_line: None,
            status_notice: None,
            telemetry: EngineTelemetrySnapshot::default(),
        }
    }
}

/// Notifications pushed from the background casting task back to the `iced::daemon`.
#[derive(Debug, Clone)]
pub enum EngineEvent {
    StatusChanged,
    /// Emitted when stored pairing credentials were updated so UI/tray refresh paired receivers.
    CredentialsChanged,
    /// Emitted when the active capture mode changes (e.g., auto-fallback from Single Window back
    /// to Mirror Display when the shared window is closed, or live tray/Studio mode switch).
    CaptureModeChanged(CaptureModeChoice),
    /// Emitted when a live capture-mode switch was cancelled in the GNOME portal dialog so
    /// the tray/UI cleanly keeps the previous active mode.
    CaptureModeReverted(CaptureModeChoice),
    PinRequired {
        device_name: String,
    },
    Stopped,
}

/// Live in-session control commands processed without tearing down RTSP/AirPlay 2.
enum LiveControlCommand {
    CaptureMode {
        mode: CaptureModeChoice,
        use_restore_token: bool,
    },
    QualityPreset(StreamQualityPreset),
    VolumeLinear(f32),
    StopMirrorOnLock(bool),
    InhibitSleep(bool),
    ShareNowPlaying(bool),
}

/// Request to start a zero-copy cast session.
pub struct StartCastRequest {
    pub device: DiscoveredDevice,
    pub capture_mode: CaptureModeChoice,
    pub quality_preset: StreamQualityPreset,
    pub require_verified_pairing: bool,
    pub stop_mirror_on_screen_lock: bool,
    pub inhibit_sleep_while_casting: bool,
    pub share_now_playing: bool,
}

/// Formats a compact sanitized MPRIS Now Playing line (`"Artist — Title"`).
pub fn format_now_playing_line(title: &str, artist: &str) -> Option<String> {
    let clean_title = sanitize_dmap_string(title);
    let clean_artist = sanitize_dmap_string(artist);
    match (!clean_artist.is_empty(), !clean_title.is_empty()) {
        (true, true) => Some(format!("{clean_artist} — {clean_title}")),
        (false, true) => Some(clean_title),
        (true, false) => Some(clean_artist),
        (false, false) => None,
    }
}

/// Per-session race-free cancellation token.
///
/// Pre-registers `Notify::notified()` via `.enable()` BEFORE checking `flag` so a `trigger()`
/// between loop steps can never be missed.
pub(crate) struct SessionStop {
    flag: AtomicBool,
    handoff_superseded: AtomicBool,
    notify: Notify,
}

impl SessionStop {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            flag: AtomicBool::new(false),
            handoff_superseded: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    pub(crate) fn trigger(&self) {
        self.flag.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub(crate) fn trigger_same_device_handoff(&self) {
        self.handoff_superseded.store(true, Ordering::Release);
        self.flag.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    pub(crate) fn is_same_device_handoff(&self) -> bool {
        self.handoff_superseded.load(Ordering::Acquire)
    }

    pub(crate) async fn wait(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_stopped() {
            return;
        }
        notified.await;
    }
}

/// Race-free future for `PipeWireVideoCapture` upstream stream termination (`source_ended`).
///
/// `PipeWireVideoCapture` signals `Notify::notify_waiters()`, which only wakes tasks already
/// registered in `Notify`'s waiter list. By calling `.enable()` BEFORE checking `is_ended()`,
/// an upstream window close that fired while `run_cast_session` was inside `flush_outputs()` or
/// between iterations resolves on the very first poll with zero sleep latency.
async fn wait_for_source_ended(notify: &Notify, is_ended: impl Fn() -> bool) {
    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if is_ended() {
        return;
    }
    notified.await;
}

/// Distinguishes an explicit user click on "Cancel" in the GNOME ScreenCast portal dialog from
/// genuine D-Bus / PipeWire / hardware initialization errors.
fn is_user_portal_cancel(err: &CoreError) -> bool {
    let msg = err.to_string();
    let reason = msg
        .split_once("failed or cancelled:")
        .map_or(msg.as_str(), |(_, tail)| tail);
    let lower = reason.to_ascii_lowercase();
    lower.contains("cancelled") || lower.contains("canceled")
}

const NO_SINK_NODE_ID: u32 = u32::MAX;
const MAX_CACHED_PTP_FALLBACK_DEVICES: usize = 64;
/// Bounded wait in `start_session()` for the outgoing task to finish RTSP `TEARDOWN` and
/// PipeWire `pw_audio.stop()` (`throwbeam_virtual_sink` destruction + default-sink restoration)
/// before the incoming session creates its virtual sink or connects TCP.
const PREV_SESSION_DRAIN_TIMEOUT: Duration = Duration::from_millis(3000);
/// Cooperative Dual `TEARDOWN` budget for normal Stop / Quit transitions.
const NORMAL_TEARDOWN_TIMEOUT: Duration = Duration::from_millis(1200);
/// Crisp Dual `TEARDOWN` budget when superseded by a same-device `AudioOnly <-> Video` handoff so
/// `TEARDOWN` + `pw_audio.stop()` always fit cleanly inside [`PREV_SESSION_DRAIN_TIMEOUT`].
const HANDOFF_TEARDOWN_TIMEOUT: Duration = Duration::from_millis(800);
/// Short cancellable post-teardown settle pause on same-device handoffs so `tvOS` and PipeWire
/// finish releasing the previous session before the new connection opens.
const SAME_DEVICE_HANDOFF_SETTLE_DELAY: Duration = Duration::from_millis(300);
/// Single-shot cancellable retry backoff when the first handshake attempt on a same-device
/// handoff hits a transient post-teardown busy or transport-reset error (`453`, `455`, `5xx`,
/// `ConnectionReset`, `ConnectionRefused`, `BrokenPipe`, or unexpected EOF).
const SAME_DEVICE_HANDOFF_RETRY_BACKOFF: Duration = Duration::from_millis(450);
/// Recency window for treating a just-torn-down session on the same `(ip, port)` as a same-device
/// handoff even across rapid back-to-back clicks or immediate Stop -> reconnect sequences.
const SAME_DEVICE_RECENT_TEARDOWN_WINDOW: Duration = Duration::from_millis(1500);

struct SharedEngineState {
    current_session_id: AtomicU64,
    meta_generation: AtomicU64,
    active_sink_node_id: AtomicU32,
    abr_current_bitrate_bps: AtomicU32,
    abr_target_bitrate_bps: AtomicU32,
    abr_congestion_level: AtomicU8,
    abr_adjustments_count: AtomicU64,
    meta: Mutex<SessionMeta>,
    telemetry: Mutex<Option<Arc<EngineTelemetry>>>,
    /// Devices that previously stalled under explicit `THROWBEAM_TIMING_PROTOCOL=ntp` and
    /// fell back to PTP; subsequent retries start directly in `PtpOnly` to avoid re-triggering
    /// the ~30s tvOS firewalled NTP lockup.
    ptp_fallback_devices: Mutex<HashSet<String>>,
    /// Active session `(session_id, (ip, port))` while a casting task is live.
    active_endpoint: Mutex<Option<(u64, (IpAddr, u16))>>,
    /// Most recent receiver `(ip, port)` that completed RTSP teardown and when it finished.
    last_teardown_endpoint: Mutex<Option<((IpAddr, u16), tokio::time::Instant)>>,
}

struct ActiveEndpointGuard {
    shared: Arc<SharedEngineState>,
    session_id: u64,
}

impl ActiveEndpointGuard {
    fn new(shared: Arc<SharedEngineState>, session_id: u64) -> Self {
        Self { shared, session_id }
    }
}

impl Drop for ActiveEndpointGuard {
    fn drop(&mut self) {
        self.shared.clear_active_endpoint_if(self.session_id);
    }
}

impl SharedEngineState {
    fn is_active_endpoint(&self, endpoint: (IpAddr, u16)) -> bool {
        self.active_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|(_, ep)| ep == endpoint)
    }

    fn set_active_endpoint(&self, session_id: u64, endpoint: (IpAddr, u16)) {
        *self
            .active_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((session_id, endpoint));
    }

    fn clear_active_endpoint_if(&self, session_id: u64) {
        let mut guard = self
            .active_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.is_some_and(|(sid, _)| sid == session_id) {
            *guard = None;
        }
    }

    fn record_teardown_endpoint(&self, endpoint: (IpAddr, u16)) {
        *self
            .last_teardown_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((endpoint, tokio::time::Instant::now()));
    }

    fn had_recent_teardown(&self, endpoint: (IpAddr, u16), window: Duration) -> bool {
        self.last_teardown_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|(ep, at)| ep == endpoint && at.elapsed() <= window)
    }
    fn resolve_initial_timing_preference(
        &self,
        device: &DiscoveredDevice,
        env_pref: TimingProtocolPreference,
    ) -> TimingProtocolPreference {
        if env_pref == TimingProtocolPreference::NtpWithPtpFallback
            && device.features.supports_ptp()
            && !device.id.is_empty()
            && self
                .ptp_fallback_devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&device.id)
        {
            eprintln!(
                "[ThrowBeam][gui] device {} previously fell back from NTP to PTP; starting directly in PTP mode",
                device.id
            );
            TimingProtocolPreference::PtpOnly
        } else {
            env_pref
        }
    }

    fn record_ptp_fallback_device(&self, device_id: &str) {
        if device_id.is_empty() {
            return;
        }
        let mut cache = self
            .ptp_fallback_devices
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_CACHED_PTP_FALLBACK_DEVICES && !cache.contains(device_id) {
            cache.clear();
        }
        cache.insert(device_id.to_string());
    }

    fn record_abr_state(&self, state: &AdaptiveBitrateState) {
        self.abr_current_bitrate_bps
            .store(state.current_bitrate_bps, Ordering::Relaxed);
        self.abr_target_bitrate_bps
            .store(state.target_bitrate_bps, Ordering::Relaxed);
        self.abr_congestion_level
            .store(state.congestion_level.as_u8(), Ordering::Relaxed);
        self.abr_adjustments_count
            .store(state.adjustments_count, Ordering::Relaxed);
    }

    fn reset_abr_state(&self) {
        self.abr_current_bitrate_bps.store(0, Ordering::Relaxed);
        self.abr_target_bitrate_bps.store(0, Ordering::Relaxed);
        self.abr_congestion_level
            .store(CongestionLevel::None.as_u8(), Ordering::Relaxed);
        self.abr_adjustments_count.store(0, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone)]
struct SessionMeta {
    phase: SessionPhase,
    active_device_id: Option<String>,
    target_name: String,
    active_mode: CaptureModeChoice,
    quality_preset: StreamQualityPreset,
    audio_only: bool,
    backend: Option<LinuxCodecBackend>,
    encoder_label: String,
    video_cipher: Option<MirrorCipherMode>,
    auth_mode: Option<SessionAuthMode>,
    timing_mode: Option<TimingMode>,
    timing_protocol: Option<TimingProtocol>,
    timing_fallback_reason: Option<TimingFallbackReason>,
    clock_id: u64,
    fps: u32,
    audio_format: Option<RealtimeAudioFormat>,
    audio_gain_boost: bool,
    node_id: Option<u32>,
    audio_label: String,
    now_playing_line: Option<String>,
    status_notice: Option<StatusNotice>,
}

impl Default for SessionMeta {
    fn default() -> Self {
        Self {
            phase: SessionPhase::Idle,
            active_device_id: None,
            target_name: "None".to_string(),
            active_mode: CaptureModeChoice::PrimaryMonitor,
            quality_preset: StreamQualityPreset::Auto,
            audio_only: false,
            backend: None,
            encoder_label: "Standby".to_string(),
            video_cipher: None,
            auth_mode: None,
            timing_mode: None,
            timing_protocol: None,
            timing_fallback_reason: None,
            clock_id: 0,
            fps: 60,
            audio_format: None,
            audio_gain_boost: false,
            node_id: None,
            audio_label: "System Audio".to_string(),
            now_playing_line: None,
            status_notice: None,
        }
    }
}

/// Context passed to a spawned casting session task (shared between production `run_cast_session`
/// and deterministic unit tests of `CastEngineController` handoff sequencing).
struct StartSessionTaskCtx {
    session_id: u64,
    req: StartCastRequest,
    shared: Arc<SharedEngineState>,
    stop: Arc<SessionStop>,
    pin_rx: mpsc::UnboundedReceiver<String>,
    ctrl_rx: mpsc::UnboundedReceiver<LiveControlCommand>,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    is_same_device_handoff: bool,
}

/// Async controller driving `LinuxCastPipeline` + `AirPlay2Session` + `TokioAirPlay2Client`
/// exclusively on a background Tokio task with linearizable session handoffs.
pub struct CastEngineController {
    shared: Arc<SharedEngineState>,
    intent_lock: Mutex<()>,
    requested_seq: AtomicU64,
    next_session_id: AtomicU64,
    current_stop: Mutex<Option<Arc<SessionStop>>>,
    pin_tx: Mutex<Option<(u64, mpsc::UnboundedSender<String>)>>,
    ctrl_tx: Mutex<Option<(u64, mpsc::UnboundedSender<LiveControlCommand>)>>,
    lifecycle_lock: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
}

impl CastEngineController {
    pub fn new(event_tx: mpsc::UnboundedSender<EngineEvent>) -> Self {
        Self {
            shared: Arc::new(SharedEngineState {
                current_session_id: AtomicU64::new(0),
                meta_generation: AtomicU64::new(1),
                active_sink_node_id: AtomicU32::new(NO_SINK_NODE_ID),
                abr_current_bitrate_bps: AtomicU32::new(0),
                abr_target_bitrate_bps: AtomicU32::new(0),
                abr_congestion_level: AtomicU8::new(CongestionLevel::None.as_u8()),
                abr_adjustments_count: AtomicU64::new(0),
                meta: Mutex::new(SessionMeta::default()),
                telemetry: Mutex::new(None),
                ptp_fallback_devices: Mutex::new(HashSet::new()),
                active_endpoint: Mutex::new(None),
                last_teardown_endpoint: Mutex::new(None),
            }),
            intent_lock: Mutex::new(()),
            requested_seq: AtomicU64::new(0),
            next_session_id: AtomicU64::new(1),
            current_stop: Mutex::new(None),
            pin_tx: Mutex::new(None),
            ctrl_tx: Mutex::new(None),
            lifecycle_lock: tokio::sync::Mutex::new(None),
            event_tx,
        }
    }

    /// Updates `dst` in-place for the 4 Hz ThrowBeam Control Sheet window without allocating or
    /// locking `SessionMeta` when `meta_generation` has not changed since the previous tick.
    pub fn refresh_snapshot(&self, dst: &mut InspectorSnapshot) {
        let cur_gen = self.shared.meta_generation.load(Ordering::Acquire);
        if dst.meta_generation != cur_gen {
            let meta = self.shared.meta.lock().unwrap_or_else(|e| e.into_inner());
            let locked_gen = self.shared.meta_generation.load(Ordering::Acquire);
            dst.phase = meta.phase.clone();
            dst.active_device_id.clone_from(&meta.active_device_id);
            dst.target_name.clone_from(&meta.target_name);
            dst.active_mode = meta.active_mode;
            dst.quality_preset = meta.quality_preset;
            dst.audio_only = meta.audio_only;
            dst.backend = meta.backend;
            dst.encoder_label.clone_from(&meta.encoder_label);
            dst.video_cipher = meta.video_cipher;
            dst.auth_mode = meta.auth_mode;
            dst.timing_mode = meta.timing_mode;
            dst.timing_protocol = meta.timing_protocol;
            dst.timing_fallback_reason = meta.timing_fallback_reason;
            dst.clock_id = meta.clock_id;
            dst.fps = meta.fps;
            dst.audio_format = meta.audio_format;
            dst.audio_gain_boost = meta.audio_gain_boost;
            dst.node_id = meta.node_id;
            dst.audio_label.clone_from(&meta.audio_label);
            dst.now_playing_line.clone_from(&meta.now_playing_line);
            dst.status_notice.clone_from(&meta.status_notice);
            dst.meta_generation = locked_gen;
        }

        if self.shared.current_session_id.load(Ordering::Acquire) != 0 {
            dst.node_id = if matches!(dst.phase, SessionPhase::Streaming) {
                let raw = self.shared.active_sink_node_id.load(Ordering::Acquire);
                (raw != NO_SINK_NODE_ID).then_some(raw)
            } else {
                None
            };
        }

        dst.telemetry = self
            .shared
            .telemetry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|t| t.snapshot())
            .unwrap_or_default();

        if dst.telemetry.current_bitrate_bps > 0 || dst.telemetry.target_bitrate_bps > 0 {
            dst.current_bitrate_bps = dst.telemetry.current_bitrate_bps;
            dst.target_bitrate_bps = dst.telemetry.target_bitrate_bps;
            dst.abr_congestion_level = dst.telemetry.congestion_level();
            dst.abr_adjustments_count = dst.telemetry.abr_adjustments_count;
        } else {
            dst.current_bitrate_bps = self.shared.abr_current_bitrate_bps.load(Ordering::Relaxed);
            dst.target_bitrate_bps = self.shared.abr_target_bitrate_bps.load(Ordering::Relaxed);
            dst.abr_congestion_level =
                CongestionLevel::from_u8(self.shared.abr_congestion_level.load(Ordering::Relaxed));
            dst.abr_adjustments_count = self.shared.abr_adjustments_count.load(Ordering::Relaxed);
        }
    }

    /// Convenience snapshot helper used by unit tests.
    #[cfg(test)]
    pub fn snapshot(&self) -> InspectorSnapshot {
        let mut snap = InspectorSnapshot::default();
        self.refresh_snapshot(&mut snap);
        snap
    }

    /// Hot-swaps the active Wayland capture mode (`PrimaryMonitor`, `SingleWindow`,
    /// `Virtual1080p60`) during an ongoing cast session without dropping RTSP or audio.
    pub fn set_capture_mode(&self, mode: CaptureModeChoice, use_restore_token: bool) {
        let active_sid = self.shared.current_session_id.load(Ordering::Acquire);
        if let Some((sid, tx)) = self
            .ctrl_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *sid == active_sid {
                let _ = tx.send(LiveControlCommand::CaptureMode {
                    mode,
                    use_restore_token,
                });
            }
        }
    }

    /// Updates the live adaptive bitrate quality preset during an active video session.
    pub fn set_quality_preset(&self, preset: StreamQualityPreset) {
        let active_sid = self.shared.current_session_id.load(Ordering::Acquire);
        if let Some((sid, tx)) = self
            .ctrl_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *sid == active_sid {
                let _ = tx.send(LiveControlCommand::QualityPreset(preset));
            }
        }
    }

    /// Sends a live normalized `[0.0, 1.0]` receiver volume update over encrypted RTSP
    /// `SET_PARAMETER` (used directly for Audio-Only speaker volume control).
    pub fn set_volume_linear(&self, linear: f32) {
        let active_sid = self.shared.current_session_id.load(Ordering::Acquire);
        if let Some((sid, tx)) = self
            .ctrl_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *sid == active_sid {
                let _ = tx.send(LiveControlCommand::VolumeLinear(linear.clamp(0.0, 1.0)));
            }
        }
    }

    /// Updates lock-screen privacy stop behavior on an active video session.
    pub fn set_stop_mirror_on_screen_lock(&self, enabled: bool) {
        let active_sid = self.shared.current_session_id.load(Ordering::Acquire);
        if let Some((sid, tx)) = self
            .ctrl_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *sid == active_sid {
                let _ = tx.send(LiveControlCommand::StopMirrorOnLock(enabled));
            }
        }
    }

    /// Updates sleep inhibition on an active video session.
    pub fn set_inhibit_sleep_while_casting(&self, enabled: bool) {
        let active_sid = self.shared.current_session_id.load(Ordering::Acquire);
        if let Some((sid, tx)) = self
            .ctrl_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *sid == active_sid {
                let _ = tx.send(LiveControlCommand::InhibitSleep(enabled));
            }
        }
    }

    /// Updates MPRIS Now Playing sharing on an active Audio-Only session.
    pub fn set_share_now_playing(&self, enabled: bool) {
        let active_sid = self.shared.current_session_id.load(Ordering::Acquire);
        if let Some((sid, tx)) = self
            .ctrl_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *sid == active_sid {
                let _ = tx.send(LiveControlCommand::ShareNowPlaying(enabled));
            }
        }
    }

    /// Updates any transient security/privacy status notice (e.g., after forgetting a receiver or
    /// starting a new action).
    pub fn set_status_notice(&self, notice: Option<StatusNotice>) {
        let mut meta = self.shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        if meta.status_notice != notice {
            meta.status_notice = notice;
            self.shared.meta_generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Transitions a terminal `SessionPhase::Error` back to `Idle` while setting `notice`
    /// atomically inside engine metadata (e.g. after a receiver is successfully forgotten).
    pub fn clear_error_phase_with_notice(&self, notice: Option<StatusNotice>) {
        let mut meta = self.shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        if matches!(meta.phase, SessionPhase::Error(_)) {
            meta.phase = SessionPhase::Idle;
            changed = true;
        }
        if meta.status_notice != notice {
            meta.status_notice = notice;
            changed = true;
        }
        if changed {
            self.shared.meta_generation.fetch_add(1, Ordering::Release);
        }
    }

    #[cfg(test)]
    pub fn set_phase_for_test(&self, phase: SessionPhase) {
        let mut meta = self.shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.phase = phase;
        self.shared.meta_generation.fetch_add(1, Ordering::Release);
    }

    #[cfg(test)]
    pub fn set_session_meta_for_test(
        &self,
        phase: SessionPhase,
        active_device_id: Option<String>,
        active_mode: CaptureModeChoice,
    ) {
        let mut meta = self.shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        meta.phase = phase;
        meta.active_device_id = active_device_id;
        meta.active_mode = active_mode;
        meta.audio_only = active_mode.is_audio_only();
        self.shared.meta_generation.fetch_add(1, Ordering::Release);
    }

    /// Submits a user-entered 4-digit PIN to an active `WaitingPin` session.
    pub fn submit_pin(&self, pin: String) {
        let active_sid = self.shared.current_session_id.load(Ordering::Acquire);
        if let Some((sid, tx)) = self
            .pin_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *sid == active_sid {
                let _ = tx.send(pin);
            }
        }
    }

    fn trigger_current_stop(&self) {
        if let Some(stop) = self
            .current_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            stop.trigger();
        }
    }

    fn trigger_current_stop_for_same_device_handoff(&self) {
        if let Some(stop) = self
            .current_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            stop.trigger_same_device_handoff();
        }
    }

    /// Requests cooperative Dual `TEARDOWN` on the active session (non-blocking) and cancels any
    /// queued session start waiting behind teardown.
    pub fn request_stop(&self) {
        let _intent = self.intent_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.requested_seq.fetch_add(1, Ordering::AcqRel);
        self.trigger_current_stop();
    }

    /// Stops any active session with a bounded timeout for Dual `TEARDOWN` before returning.
    pub async fn stop_gracefully(&self, timeout: Duration) {
        self.request_stop();
        let handle = self.lifecycle_lock.lock().await.take();
        if let Some(h) = handle {
            let _ = tokio::time::timeout(timeout, h).await;
        }
    }

    /// Stops any previous session gracefully (serialized across rapid receiver clicks) and starts
    /// a new casting task.
    pub async fn start_session(&self, req: StartCastRequest) {
        self.start_session_with_runner(req, |ctx| {
            tokio::spawn(async move {
                run_cast_session(
                    ctx.session_id,
                    ctx.req,
                    ctx.shared,
                    ctx.stop,
                    ctx.pin_rx,
                    ctx.ctrl_rx,
                    ctx.event_tx,
                    ctx.is_same_device_handoff,
                )
                .await;
            })
        })
        .await;
    }

    async fn start_session_with_runner(
        &self,
        req: StartCastRequest,
        spawn_runner: impl FnOnce(StartSessionTaskCtx) -> JoinHandle<()>,
    ) {
        let target_endpoint = (req.device.ip, req.device.port);
        let target_name = friendly_device_name(&req.device);
        let is_audio_only = req.capture_mode.is_audio_only() || req.device.is_audio_only();
        let effective_mode = if is_audio_only {
            CaptureModeChoice::AudioOnly
        } else {
            req.capture_mode
        };

        // Allocate & publish the new `session_id` + transition metadata BEFORE stopping and
        // draining `prev_handle`. That guarantees the outgoing task's `update_phase(Stopping/Idle)`
        // and `emit_session_event(Stopped)` observe `current_session_id != old_session_id` and
        // never flash Disconnected/Idle onto the Control Sheet or tray mid-handoff.
        let (my_seq, session_id, same_device_active) = {
            let _intent = self.intent_lock.lock().unwrap_or_else(|e| e.into_inner());
            let my_seq = self.requested_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let session_id = self.next_session_id.fetch_add(1, Ordering::AcqRel);
            let same_device_active = self.shared.is_active_endpoint(target_endpoint);

            self.shared
                .current_session_id
                .store(session_id, Ordering::Release);
            self.shared
                .active_sink_node_id
                .store(NO_SINK_NODE_ID, Ordering::Release);
            self.shared.reset_abr_state();
            {
                let mut t_guard = self
                    .shared
                    .telemetry
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *t_guard = None;
            }
            {
                let mut meta = self.shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                *meta = SessionMeta {
                    phase: if is_audio_only {
                        SessionPhase::Connecting
                    } else {
                        SessionPhase::WaitingPortal
                    },
                    active_device_id: Some(req.device.id.clone()),
                    target_name: target_name.clone(),
                    active_mode: effective_mode,
                    quality_preset: req.quality_preset,
                    audio_only: is_audio_only,
                    backend: None,
                    encoder_label: if is_audio_only {
                        "Audio Only".to_string()
                    } else {
                        "Initializing…".to_string()
                    },
                    video_cipher: None,
                    auth_mode: None,
                    timing_mode: None,
                    timing_protocol: None,
                    timing_fallback_reason: None,
                    clock_id: 0,
                    fps: if is_audio_only {
                        0
                    } else {
                        req.quality_preset.target_fps()
                    },
                    audio_format: None,
                    audio_gain_boost: false,
                    node_id: None,
                    audio_label: format!("ThrowBeam ({target_name})"),
                    now_playing_line: None,
                    status_notice: None,
                };
                self.shared.meta_generation.fetch_add(1, Ordering::Release);
            }
            let _ = self.event_tx.send(EngineEvent::StatusChanged);

            if same_device_active {
                self.trigger_current_stop_for_same_device_handoff();
            } else {
                self.trigger_current_stop();
            }

            (my_seq, session_id, same_device_active)
        };

        let mut lifecycle_guard = self.lifecycle_lock.lock().await;
        if let Some(prev_handle) = lifecycle_guard.take() {
            let _ = tokio::time::timeout(PREV_SESSION_DRAIN_TIMEOUT, prev_handle).await;
        }

        let is_same_device_handoff = same_device_active
            || self
                .shared
                .had_recent_teardown(target_endpoint, SAME_DEVICE_RECENT_TEARDOWN_WINDOW);

        let stop = SessionStop::new();
        let (pin_tx, pin_rx) = mpsc::unbounded_channel();
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();

        // Re-check `requested_seq` atomically under `intent_lock` while installing the new stop
        // token and control channels so a concurrent `request_stop()` or newer `start_session()`
        // can never race between checking `requested_seq` and spawning the new task.
        let superseded = {
            let _intent = self.intent_lock.lock().unwrap_or_else(|e| e.into_inner());
            if self.requested_seq.load(Ordering::Acquire) != my_seq {
                true
            } else {
                {
                    let mut stop_guard =
                        self.current_stop.lock().unwrap_or_else(|e| e.into_inner());
                    *stop_guard = Some(Arc::clone(&stop));
                }
                {
                    let mut guard = self.pin_tx.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some((session_id, pin_tx));
                }
                {
                    let mut guard = self.ctrl_tx.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some((session_id, ctrl_tx));
                }
                self.shared.set_active_endpoint(session_id, target_endpoint);
                false
            }
        };

        // If a newer start_session or request_stop arrived while tearing down the old session,
        // yield immediately. When superseded by `request_stop()`, `current_session_id` is still
        // `session_id`, so these calls cleanly transition UI back to Idle + Stopped; when
        // superseded by a newer `start_session()`, `current_session_id` already advanced, so both
        // calls are no-ops.
        if superseded {
            update_phase(
                &self.shared,
                session_id,
                &self.event_tx,
                SessionPhase::Idle,
                None,
            );
            emit_session_event(
                &self.shared,
                session_id,
                &self.event_tx,
                EngineEvent::Stopped,
            );
            return;
        }

        let task = spawn_runner(StartSessionTaskCtx {
            session_id,
            req,
            shared: Arc::clone(&self.shared),
            stop,
            pin_rx,
            ctrl_rx,
            event_tx: self.event_tx.clone(),
            is_same_device_handoff,
        });

        *lifecycle_guard = Some(task);
    }
}

fn emit_session_event(
    shared: &SharedEngineState,
    session_id: u64,
    event_tx: &mpsc::UnboundedSender<EngineEvent>,
    ev: EngineEvent,
) {
    if shared.current_session_id.load(Ordering::Acquire) == session_id {
        let _ = event_tx.send(ev);
    }
}

fn sync_virtual_sink_node_id(
    shared: &SharedEngineState,
    session_id: u64,
    event_tx: &mpsc::UnboundedSender<EngineEvent>,
    node_id: Option<u32>,
) {
    if shared.current_session_id.load(Ordering::Acquire) != session_id {
        return;
    }
    let changed = {
        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        if shared.current_session_id.load(Ordering::Acquire) != session_id {
            return;
        }
        let effective = if matches!(meta.phase, SessionPhase::Streaming) {
            node_id
        } else {
            None
        };
        let eff_raw = effective.unwrap_or(NO_SINK_NODE_ID);
        let prev_raw = shared.active_sink_node_id.swap(eff_raw, Ordering::AcqRel);
        if meta.node_id != effective || prev_raw != eff_raw {
            meta.node_id = effective;
            shared.meta_generation.fetch_add(1, Ordering::Release);
            true
        } else {
            false
        }
    };
    if changed {
        let _ = event_tx.send(EngineEvent::StatusChanged);
    }
}

fn update_phase(
    shared: &SharedEngineState,
    session_id: u64,
    event_tx: &mpsc::UnboundedSender<EngineEvent>,
    phase: SessionPhase,
    target_name: Option<String>,
) {
    if shared.current_session_id.load(Ordering::Acquire) != session_id {
        return;
    }
    {
        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        if shared.current_session_id.load(Ordering::Acquire) != session_id {
            return;
        }
        if matches!(phase, SessionPhase::Idle | SessionPhase::Error(_)) {
            meta.active_device_id = None;
            meta.auth_mode = None;
            meta.now_playing_line = None;
        }
        if !matches!(phase, SessionPhase::Streaming) {
            meta.node_id = None;
            meta.now_playing_line = None;
            shared
                .active_sink_node_id
                .store(NO_SINK_NODE_ID, Ordering::Release);
        }
        meta.phase = phase;
        if let Some(name) = target_name {
            meta.target_name = name;
        }
        shared.meta_generation.fetch_add(1, Ordering::Release);
    }
    let _ = event_tx.send(EngineEvent::StatusChanged);
}

/// Pre-zeroed 44.1 kHz stereo S16LE silence frame (`1408` bytes = `352` stereo samples).
/// Continuous silence fallback keeps `streamType = 96` RTP sequence numbers & timestamps
/// unbroken when no application is playing audio or GNOME output is temporarily switched.
static SILENCE_PCM_FRAME: [u8; throwbeam_core::RAW_PCM_FRAME_BYTES] =
    [0u8; throwbeam_core::RAW_PCM_FRAME_BYTES];

/// Number of `250 ms` telemetry sync ticks (`8 * 250 ms = 2.0 s`) between `/proc/net/wireless` reads.
const WIFI_PROC_POLL_EVERY_TICKS: u8 = 8;

/// Maximum queued live `audio_ring` frames (`24 * 7.98 ms = 191.6 ms`) before trimming stale excess
/// down to `LIVE_AUDIO_TRIM_KEEP_FRAMES` (`8 * 7.98 ms = 63.8 ms`), accommodating `2048`/`4096`-sample
/// PipeWire quanta (`6–12` frames per callback) without spurious drops while still bounding severe stalls.
const MAX_LIVE_AUDIO_RING_FRAMES: usize = 24;
const LIVE_AUDIO_TRIM_KEEP_FRAMES: usize = 8;
const MAX_AUDIO_DRAIN_PER_BATCH: usize = 32;

/// Idle starvation windows before emitting synthetic `SILENCE_PCM_FRAME` keepalives:
/// - `100 ms` (`< 150 ms` idle-gap threshold) when zero PipeWire links are active.
/// - `350 ms` when passive per-app links are active (well above PipeWire's `8192`-sample max quantum
///   = `185.8 ms` so relaxed Chromium/EasyEffects quanta NEVER race synthetic silence).
/// - `500 ms` emergency daemon-stall guard when `throwbeam_virtual_sink` (`support.null-audio-sink`,
///   `node.pause-on-idle = false`) is active, since its monitor port already emits continuous
///   PipeWire-clocked zero PCM every graph cycle even when paused or silent.
const SILENCE_UNLINKED_STARVATION: Duration = Duration::from_millis(100);
const SILENCE_LINKED_STARVATION: Duration = Duration::from_millis(350);
const SILENCE_VIRTUAL_SINK_STARVATION: Duration = Duration::from_millis(500);

struct ConnectedHandshake {
    client: TokioAirPlay2Client<AirPlay2Session, OsRng>,
    video_cipher: Option<MirrorCipherMode>,
    auth_mode: Option<SessionAuthMode>,
    #[allow(dead_code)]
    fell_back_to_ptp: bool,
    #[allow(dead_code)]
    fell_back_to_ntp: bool,
}

enum HandshakeOutcome {
    Ready(Box<ConnectedHandshake>),
    Cancelled,
    /// Stored receiver Ed25519 identity failed Pair-Verify; silent downgrade MUST be refused.
    IdentityMismatch(String),
    Error(String),
}

const NTP_STALL_FIREWALL_HINT: &str = " (NTP timing received 0 responses and PTP fallback also failed — check whether your local firewall, e.g. UFW, is blocking inbound LAN UDP from the receiver)";

#[inline]
fn format_handshake_error(base: String, fell_back_to_ptp: bool) -> String {
    if fell_back_to_ptp {
        format!("{base}{NTP_STALL_FIREWALL_HINT}")
    } else {
        base
    }
}

/// Classifies transient post-teardown busy or transport-reset failures (`RTSP 453`, `RTSP 455`,
/// `RTSP 500..=599`, `ConnectionReset`, `ConnectionRefused`, `BrokenPipe`, `unexpected EOF`, or
/// immediate control-channel close) that occur on `tvOS` immediately after tearing down a previous
/// session on the same `(ip, port)`.
///
/// NEVER classifies identity mismatches, PIN/authentication rejections, crypto errors, or invalid
/// arguments as retryable.
fn is_transient_post_teardown_error(err: &CoreError) -> bool {
    match err {
        CoreError::RtspStatus { status, .. } => {
            *status == 453 || *status == 455 || (500..=599).contains(status)
        }
        CoreError::Network(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("connection reset")
                || lower.contains("connectionreset")
                || lower.contains("connection refused")
                || lower.contains("connectionrefused")
                || lower.contains("broken pipe")
                || lower.contains("brokenpipe")
                || lower.contains("unexpected eof")
                || lower.contains("unexpected end of file")
                || lower.contains("early eof")
                || lower.contains("receiver closed the rtsp control channel")
                || lower.contains("closed by peer")
                || lower.contains("peer closed")
        }
        CoreError::PairingFailed(msg) => {
            if let Some((_, tail)) = msg.split_once("returned HTTP status ") {
                let code_str: String = tail.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(code) = code_str.parse::<u16>() {
                    return code == 453 || code == 455 || (500..=599).contains(&code);
                }
            }
            false
        }
        CoreError::IdentityVerificationMismatch(_)
        | CoreError::Crypto(_)
        | CoreError::InvalidArgument(_)
        | CoreError::ProtocolParse(_)
        | CoreError::BinaryPlist(_)
        | CoreError::Capture(_)
        | CoreError::Encode(_)
        | CoreError::RingBufferFull { .. }
        | CoreError::Unsupported(_) => false,
    }
}

/// Builds the standalone PipeWire audio capture configuration for Audio-Only mode, creating
/// ThrowBeam's virtual output sink (`"ThrowBeam (<target>)"`) so desktop Sound Settings shows
/// ThrowBeam as the active output, mutes local laptop speakers, and restores cleanly on stop.
fn build_audio_only_capture_config(
    target_name: &str,
    sample_rate: u32,
) -> StandaloneAudioCaptureConfig {
    let trimmed = target_name.trim();
    let description = if trimmed.is_empty() {
        "ThrowBeam".to_string()
    } else {
        format!("ThrowBeam ({trimmed})")
    };
    StandaloneAudioCaptureConfig::virtual_sink(Some(description))
        .with_sample_rate(sample_rate)
        .with_manage_default_sink(true)
        .without_silence_pacing()
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn connect_and_drive_handshake(
    device: &DiscoveredDevice,
    initial_auth: AirPlay2Auth,
    initial_timing_pref: TimingProtocolPreference,
    stream_mode: SessionStreamMode,
    source_width: u32,
    source_height: u32,
    client_epoch: tokio::time::Instant,
    timeouts: HandshakeTimeouts,
    stop: &SessionStop,
    pin_rx: &mut mpsc::UnboundedReceiver<String>,
    on_pin_required: impl FnMut(),
    on_connecting_resumed: impl FnMut(),
    on_paired: impl FnMut(DeviceCredential),
    on_ptp_fallback: impl FnMut(),
) -> HandshakeOutcome {
    connect_and_drive_handshake_with_policy(
        device,
        initial_auth,
        false,
        initial_timing_pref,
        stream_mode,
        source_width,
        source_height,
        client_epoch,
        timeouts,
        stop,
        pin_rx,
        on_pin_required,
        on_connecting_resumed,
        on_paired,
        on_ptp_fallback,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn connect_and_drive_handshake_with_policy(
    device: &DiscoveredDevice,
    initial_auth: AirPlay2Auth,
    require_paired: bool,
    initial_timing_pref: TimingProtocolPreference,
    stream_mode: SessionStreamMode,
    source_width: u32,
    source_height: u32,
    client_epoch: tokio::time::Instant,
    timeouts: HandshakeTimeouts,
    stop: &SessionStop,
    pin_rx: &mut mpsc::UnboundedReceiver<String>,
    on_pin_required: impl FnMut(),
    on_connecting_resumed: impl FnMut(),
    on_paired: impl FnMut(DeviceCredential),
    on_ptp_fallback: impl FnMut(),
) -> HandshakeOutcome {
    connect_and_drive_handshake_with_handoff(
        device,
        initial_auth,
        require_paired,
        initial_timing_pref,
        stream_mode,
        source_width,
        source_height,
        client_epoch,
        timeouts,
        None,
        stop,
        pin_rx,
        on_pin_required,
        on_connecting_resumed,
        on_paired,
        on_ptp_fallback,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_drive_handshake_with_handoff(
    device: &DiscoveredDevice,
    initial_auth: AirPlay2Auth,
    require_paired: bool,
    initial_timing_pref: TimingProtocolPreference,
    stream_mode: SessionStreamMode,
    source_width: u32,
    source_height: u32,
    client_epoch: tokio::time::Instant,
    timeouts: HandshakeTimeouts,
    handoff_retry_backoff: Option<Duration>,
    stop: &SessionStop,
    pin_rx: &mut mpsc::UnboundedReceiver<String>,
    mut on_pin_required: impl FnMut(),
    mut on_connecting_resumed: impl FnMut(),
    mut on_paired: impl FnMut(DeviceCredential),
    mut on_ptp_fallback: impl FnMut(),
) -> HandshakeOutcome {
    let mut budget = HandshakeBudget::new(timeouts.outer_connecting, timeouts.ntp_stall_fallback);
    let mut current_auth = initial_auth;
    let mut attempt_timing = initial_timing_pref;
    let mut fell_back_to_ptp = false;
    let mut fell_back_to_ntp = false;
    let mut handoff_retried = false;
    let mut pin_prompted = false;
    let idle_notify = Notify::new();

    'attempt: loop {
        if stop.is_stopped() {
            return HandshakeOutcome::Cancelled;
        }
        let now = tokio::time::Instant::now();
        budget.resume_network(now);
        if budget.remaining_outer(now).is_zero() {
            return HandshakeOutcome::Error(format_handshake_error(
                "Connection timed out waiting for receiver handshake".to_string(),
                fell_back_to_ptp,
            ));
        }

        let mut session_cfg = if stream_mode.is_audio_only() {
            AirPlay2SessionConfig::new_audio_only(device.clone(), current_auth.clone())
        } else {
            AirPlay2SessionConfig::new(device.clone(), current_auth.clone())
        }
        .with_require_paired(require_paired);
        session_cfg.timing_protocol = attempt_timing;
        if !stream_mode.is_audio_only() {
            session_cfg.source_width = source_width;
            session_cfg.source_height = source_height;
        }

        let session = AirPlay2Session::new(session_cfg);
        let mut client =
            TokioAirPlay2Client::with_rng_and_epoch(device.ip, session, OsRng, client_epoch);
        let mut pin_submitted_awaiting_pair = false;
        let mut established_auth_mode: Option<SessionAuthMode> = None;

        // 1. Connect TCP control channel (bounded by NTP stall / outer network budget)
        let watch_fallback_connect = can_fallback_to_ptp(
            attempt_timing,
            device.features.supports_ptp(),
            fell_back_to_ptp,
            client.protocol().ntp_timing_responses_sent(),
            pin_submitted_awaiting_pair,
        );
        let (connect_deadline, _) =
            budget.next_deadline(tokio::time::Instant::now(), watch_fallback_connect);

        let connect_res = tokio::select! {
            biased;
            _ = stop.wait() => return HandshakeOutcome::Cancelled,
            res = tokio::time::timeout_at(connect_deadline, client.connect_control(device.port)) => res,
        };

        let mut pending_batch: Vec<SessionEvent> = match connect_res {
            Ok(Ok(events)) => events,
            Ok(Err(e)) => {
                if is_identity_verification_mismatch_error(&e) {
                    return HandshakeOutcome::IdentityMismatch(e.to_string());
                }
                if let Some(backoff) = handoff_retry_backoff {
                    if !handoff_retried && !pin_prompted && is_transient_post_teardown_error(&e) {
                        eprintln!(
                            "[ThrowBeam][gui] same-device handoff connect hit transient post-teardown error ({e}); retrying once after {} ms",
                            backoff.as_millis()
                        );
                        drop(client);
                        handoff_retried = true;
                        tokio::select! {
                            biased;
                            _ = stop.wait() => return HandshakeOutcome::Cancelled,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        budget = HandshakeBudget::new(
                            timeouts.outer_connecting,
                            timeouts.ntp_stall_fallback,
                        );
                        continue 'attempt;
                    }
                }
                let now = tokio::time::Instant::now();
                if is_handshake_timeout_error(&e)
                    && can_fallback_to_ptp(
                        attempt_timing,
                        device.features.supports_ptp(),
                        fell_back_to_ptp,
                        client.protocol().ntp_timing_responses_sent(),
                        pin_submitted_awaiting_pair,
                    )
                    && !budget.remaining_outer(now).is_zero()
                {
                    eprintln!(
                        "[ThrowBeam][gui] NTP handshake connect timed out ({e}); retrying once with PTP timing"
                    );
                    fell_back_to_ptp = true;
                    on_ptp_fallback();
                    attempt_timing = TimingProtocolPreference::PtpOnly;
                    budget.reset_attempt(tokio::time::Instant::now());
                    continue 'attempt;
                }
                if is_handshake_timeout_error(&e)
                    && attempt_timing == TimingProtocolPreference::PtpWithNtpFallback
                    && can_fallback_to_ntp(attempt_timing, fell_back_to_ntp)
                    && !budget.remaining_outer(now).is_zero()
                {
                    eprintln!(
                        "[ThrowBeam][gui] PTP handshake connect timed out ({e}); retrying once with NTP timing"
                    );
                    fell_back_to_ntp = true;
                    attempt_timing = TimingProtocolPreference::NtpOnly;
                    budget.reset_attempt(tokio::time::Instant::now());
                    continue 'attempt;
                }
                return HandshakeOutcome::Error(format_handshake_error(
                    format!("Control connect failed: {e}"),
                    fell_back_to_ptp,
                ));
            }
            Err(_elapsed) => {
                let now = tokio::time::Instant::now();
                if can_fallback_to_ptp(
                    attempt_timing,
                    device.features.supports_ptp(),
                    fell_back_to_ptp,
                    client.protocol().ntp_timing_responses_sent(),
                    pin_submitted_awaiting_pair,
                ) && !budget.remaining_outer(now).is_zero()
                {
                    eprintln!(
                        "[ThrowBeam][gui] NTP handshake connect stalled after {:.1}s (0 NTP responses); retrying once with PTP timing",
                        timeouts.ntp_stall_fallback.as_secs_f32()
                    );
                    fell_back_to_ptp = true;
                    on_ptp_fallback();
                    attempt_timing = TimingProtocolPreference::PtpOnly;
                    budget.reset_attempt(tokio::time::Instant::now());
                    continue 'attempt;
                }
                return HandshakeOutcome::Error(format_handshake_error(
                    "Connection timed out waiting for receiver control channel".to_string(),
                    fell_back_to_ptp,
                ));
            }
        };

        // 2. Drive handshake to StreamingReady (pausing network budget while WaitingPin)
        loop {
            if stop.is_stopped() {
                best_effort_teardown(&mut client, timeouts.cancel_teardown).await;
                return HandshakeOutcome::Cancelled;
            }

            let mut pin_requested = false;
            let mut ready_cipher: Option<MirrorCipherMode> = None;
            while let Some(ev) = client.pop_event() {
                pending_batch.push(ev);
            }
            for ev in pending_batch.drain(..) {
                match ev {
                    SessionEvent::Paired(cred) => {
                        on_paired(cred.clone());
                        current_auth = AirPlay2Auth::PairedCredential(cred);
                        pin_submitted_awaiting_pair = false;
                        budget.reset_attempt(tokio::time::Instant::now());
                    }
                    SessionEvent::AuthModeEstablished(mode) => {
                        established_auth_mode = Some(mode);
                    }
                    SessionEvent::PinRequired => {
                        pin_requested = true;
                    }
                    SessionEvent::StreamingReady { video_cipher, .. } => {
                        ready_cipher = Some(video_cipher);
                    }
                    _ => {}
                }
            }

            if let Some(video_cipher) = ready_cipher {
                let auth_mode = established_auth_mode.or_else(|| client.protocol().auth_mode());
                return HandshakeOutcome::Ready(Box::new(ConnectedHandshake {
                    video_cipher: (!stream_mode.is_audio_only()).then_some(video_cipher),
                    auth_mode,
                    client,
                    fell_back_to_ptp,
                    fell_back_to_ntp,
                }));
            }

            if pin_requested {
                pin_prompted = true;
                budget.pause_for_pin(tokio::time::Instant::now());
                on_pin_required();

                let pin_opt = tokio::select! {
                    biased;
                    _ = stop.wait() => None,
                    p = pin_rx.recv() => p,
                };
                let Some(pin) = pin_opt else {
                    best_effort_teardown(&mut client, timeouts.cancel_teardown).await;
                    return HandshakeOutcome::Cancelled;
                };

                on_connecting_resumed();
                let resume_now = tokio::time::Instant::now();
                budget.resume_network(resume_now);
                if budget.remaining_outer(resume_now).is_zero() {
                    best_effort_teardown(&mut client, timeouts.cancel_teardown).await;
                    return HandshakeOutcome::Error(
                        "Connection timed out waiting for receiver handshake".to_string(),
                    );
                }

                if matches!(current_auth, AirPlay2Auth::InteractiveOnScreenPin) {
                    pin_submitted_awaiting_pair = true;
                }
                let supply_deadline = budget.outer_deadline(resume_now);
                let supply_res = tokio::select! {
                    biased;
                    _ = stop.wait() => {
                        best_effort_teardown(&mut client, timeouts.cancel_teardown).await;
                        return HandshakeOutcome::Cancelled;
                    }
                    res = tokio::time::timeout_at(supply_deadline, client.supply_pin(pin)) => res,
                };
                match supply_res {
                    Ok(Ok(evs)) => {
                        pending_batch.extend(evs);
                        continue;
                    }
                    Ok(Err(e)) => {
                        while let Some(ev) = client.pop_event() {
                            if let SessionEvent::Paired(cred) = ev {
                                on_paired(cred);
                            }
                        }
                        if is_identity_verification_mismatch_error(&e) {
                            return HandshakeOutcome::IdentityMismatch(e.to_string());
                        }
                        return HandshakeOutcome::Error(format!("PIN verification failed: {e}"));
                    }
                    Err(_elapsed) => {
                        return HandshakeOutcome::Error(
                            "Connection timed out while verifying PIN with receiver".to_string(),
                        );
                    }
                }
            }

            let step_now = tokio::time::Instant::now();
            if budget.remaining_outer(step_now).is_zero() {
                best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                return HandshakeOutcome::Error(
                    "Connection timed out waiting for receiver handshake".to_string(),
                );
            }

            let watch_ntp_fallback = can_fallback_to_ptp(
                attempt_timing,
                device.features.supports_ptp(),
                fell_back_to_ptp,
                client.protocol().ntp_timing_responses_sent(),
                pin_submitted_awaiting_pair,
            );
            let outer_deadline = budget.outer_deadline(step_now);
            let (step_deadline, is_ntp_fallback_deadline) =
                budget.next_deadline(step_now, watch_ntp_fallback);
            // Allow `step_with_notifiers` to return cancel-safely via `ExternalDeadline` at
            // `step_deadline` while still bounding a blocked `open_tcp_channel` inside flush.
            let hard_deadline = if is_ntp_fallback_deadline {
                (step_deadline + Duration::from_millis(50)).min(outer_deadline)
            } else {
                outer_deadline
            };

            let step_res = tokio::select! {
                biased;
                _ = stop.wait() => {
                    best_effort_teardown(&mut client, timeouts.cancel_teardown).await;
                    return HandshakeOutcome::Cancelled;
                }
                res = tokio::time::timeout_at(
                    hard_deadline,
                    client.step_with_notifiers(&idle_notify, &idle_notify, Some(step_deadline)),
                ) => res,
            };

            match step_res {
                Ok(Ok(ClientStepWake::Events(evs))) => {
                    pending_batch.extend(evs);
                }
                Ok(Ok(ClientStepWake::AudioNotified | ClientStepWake::VideoNotified)) => {}
                Ok(Ok(ClientStepWake::ExternalDeadline)) => {
                    while let Some(ev) = client.pop_event() {
                        match ev {
                            SessionEvent::Paired(cred) => {
                                on_paired(cred.clone());
                                current_auth = AirPlay2Auth::PairedCredential(cred);
                                pin_submitted_awaiting_pair = false;
                            }
                            SessionEvent::AuthModeEstablished(mode) => {
                                established_auth_mode = Some(mode);
                            }
                            _ => {}
                        }
                    }

                    let now = tokio::time::Instant::now();
                    if is_ntp_fallback_deadline
                        && can_fallback_to_ptp(
                            attempt_timing,
                            device.features.supports_ptp(),
                            fell_back_to_ptp,
                            client.protocol().ntp_timing_responses_sent(),
                            pin_submitted_awaiting_pair,
                        )
                        && !budget.remaining_outer(now).is_zero()
                    {
                        eprintln!(
                            "[ThrowBeam][gui] NTP timing handshake stalled after {:.1}s (0 NTP responses); retrying once with PTP timing",
                            budget.attempt_elapsed(now).as_secs_f32()
                        );
                        tokio::select! {
                            biased;
                            _ = stop.wait() => return HandshakeOutcome::Cancelled,
                            _ = best_effort_teardown(&mut client, timeouts.fallback_teardown) => {}
                        }
                        if stop.is_stopped() {
                            return HandshakeOutcome::Cancelled;
                        }
                        fell_back_to_ptp = true;
                        on_ptp_fallback();
                        attempt_timing = TimingProtocolPreference::PtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }

                    if budget.remaining_outer(now).is_zero() {
                        best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                        return HandshakeOutcome::Error(format_handshake_error(
                            "Connection timed out waiting for receiver handshake".to_string(),
                            fell_back_to_ptp,
                        ));
                    }
                }
                Ok(Err(e)) => {
                    while let Some(ev) = client.pop_event() {
                        if let SessionEvent::Paired(cred) = ev {
                            on_paired(cred.clone());
                            current_auth = AirPlay2Auth::PairedCredential(cred);
                            pin_submitted_awaiting_pair = false;
                        }
                    }
                    if is_identity_verification_mismatch_error(&e) {
                        return HandshakeOutcome::IdentityMismatch(e.to_string());
                    }
                    if let Some(backoff) = handoff_retry_backoff {
                        if !handoff_retried && !pin_prompted && is_transient_post_teardown_error(&e)
                        {
                            eprintln!(
                                "[ThrowBeam][gui] same-device handoff handshake hit transient post-teardown error ({e}); retrying once after {} ms",
                                backoff.as_millis()
                            );
                            drop(client);
                            handoff_retried = true;
                            tokio::select! {
                                biased;
                                _ = stop.wait() => return HandshakeOutcome::Cancelled,
                                _ = tokio::time::sleep(backoff) => {}
                            }
                            budget = HandshakeBudget::new(
                                timeouts.outer_connecting,
                                timeouts.ntp_stall_fallback,
                            );
                            continue 'attempt;
                        }
                    }
                    let now = tokio::time::Instant::now();
                    if is_handshake_timeout_error(&e)
                        && can_fallback_to_ptp(
                            attempt_timing,
                            device.features.supports_ptp(),
                            fell_back_to_ptp,
                            client.protocol().ntp_timing_responses_sent(),
                            pin_submitted_awaiting_pair,
                        )
                        && !budget.remaining_outer(now).is_zero()
                    {
                        eprintln!(
                            "[ThrowBeam][gui] NTP timing handshake timed out ({e}; 0 NTP responses); retrying once with PTP timing"
                        );
                        tokio::select! {
                            biased;
                            _ = stop.wait() => return HandshakeOutcome::Cancelled,
                            _ = best_effort_teardown(&mut client, timeouts.fallback_teardown) => {}
                        }
                        if stop.is_stopped() {
                            return HandshakeOutcome::Cancelled;
                        }
                        fell_back_to_ptp = true;
                        on_ptp_fallback();
                        attempt_timing = TimingProtocolPreference::PtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }
                    if is_handshake_timeout_error(&e)
                        && attempt_timing == TimingProtocolPreference::PtpWithNtpFallback
                        && can_fallback_to_ntp(attempt_timing, fell_back_to_ntp)
                        && !budget.remaining_outer(now).is_zero()
                    {
                        eprintln!(
                            "[ThrowBeam][gui] PTP timing handshake timed out ({e}); retrying once with NTP timing"
                        );
                        tokio::select! {
                            biased;
                            _ = stop.wait() => return HandshakeOutcome::Cancelled,
                            _ = best_effort_teardown(&mut client, timeouts.fallback_teardown) => {}
                        }
                        if stop.is_stopped() {
                            return HandshakeOutcome::Cancelled;
                        }
                        fell_back_to_ntp = true;
                        attempt_timing = TimingProtocolPreference::NtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }
                    return HandshakeOutcome::Error(format_handshake_error(
                        format!("Handshake failed: {e}"),
                        fell_back_to_ptp,
                    ));
                }
                Err(_elapsed) => {
                    while let Some(ev) = client.pop_event() {
                        if let SessionEvent::Paired(cred) = ev {
                            on_paired(cred.clone());
                            current_auth = AirPlay2Auth::PairedCredential(cred);
                            pin_submitted_awaiting_pair = false;
                        }
                    }
                    let now = tokio::time::Instant::now();
                    if is_ntp_fallback_deadline
                        && can_fallback_to_ptp(
                            attempt_timing,
                            device.features.supports_ptp(),
                            fell_back_to_ptp,
                            client.protocol().ntp_timing_responses_sent(),
                            pin_submitted_awaiting_pair,
                        )
                        && !budget.remaining_outer(now).is_zero()
                    {
                        eprintln!(
                            "[ThrowBeam][gui] NTP timing handshake stalled after {:.1}s (0 NTP responses); retrying once with PTP timing",
                            budget.attempt_elapsed(now).as_secs_f32()
                        );
                        fell_back_to_ptp = true;
                        on_ptp_fallback();
                        attempt_timing = TimingProtocolPreference::PtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }
                    return HandshakeOutcome::Error(format_handshake_error(
                        "Connection timed out waiting for receiver handshake".to_string(),
                        fell_back_to_ptp,
                    ));
                }
            }
        }
    }
}

type TimingSyncSnapshot = (
    Option<TimingMode>,
    Option<TimingProtocol>,
    Option<TimingFallbackReason>,
    u64,
);

/// Media & telemetry pump state shared between normal streaming iterations and live portal
/// hot-swaps (`set_capture_mode`) so RTSP `/feedback` heartbeats, PTP `0xD7` sync, audio, and
/// video stay 100% live even while GNOME's Window Picker dialog is open on screen.
struct StreamPumpCtx {
    audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
    audio_notify: Arc<Notify>,
    audio_batch: Vec<AudioFrame>,
    video_ring: Arc<FramePoolRingBuffer<16>>,
    video_notify: Arc<Notify>,
    keyframe_requested: Arc<AtomicBool>,
    latest_avcc: Arc<Mutex<Option<Vec<u8>>>>,
    avcc_generation: Arc<AtomicU64>,
    awaiting_idr: bool,
    telemetry: Arc<EngineTelemetry>,
    abr: Option<AdaptiveBitrateController>,
    last_sent_avcc: Option<Vec<u8>>,
    seen_avcc_gen: u64,
    last_synced_timing: TimingSyncSnapshot,
    last_synced_sink_node_id: Option<u32>,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    wifi_tick_counter: u8,
    next_sync_at: tokio::time::Instant,
    next_silence_at: tokio::time::Instant,
    local_rng: OsRng,
    session_err: Option<String>,
}

impl StreamPumpCtx {
    fn build_abr_sample(
        &self,
        v_stats: &throwbeam_core::airplay2::video::VideoSenderStats,
        a_stats: &throwbeam_core::AudioSenderStats,
        fb_count: u64,
    ) -> AdaptiveBitrateSample {
        let transport = SinkTransportStats {
            video_frames_sent: v_stats.frames_sent,
            video_keyframes_sent: v_stats.keyframes_sent,
            video_bytes_sent: v_stats.bytes_sent,
            audio_packets_sent: a_stats.packets_sent,
            audio_nacks_received: a_stats.nacks_received,
            audio_retransmits_sent: a_stats.retransmits_sent,
            avg_write_latency_us: 0,
            heartbeats_sent: fb_count,
        };
        let wifi_dbm = self.telemetry.wifi_signal_dbm.load(Ordering::Relaxed);
        let wifi_lq = self.telemetry.wifi_link_quality.load(Ordering::Relaxed);
        AdaptiveBitrateSample {
            transport,
            rtt_us: None,
            wifi_signal_dbm: (wifi_dbm < 0).then_some(wifi_dbm),
            wifi_link_quality: (wifi_lq > 0).then_some(wifi_lq),
            dropped_video_frames: self.telemetry.ring_overruns.load(Ordering::Relaxed),
            send_queue_depth: self.video_ring.len() as u32,
            send_queue_capacity: 16,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn drain_audio_batch(
        &mut self,
        client: &mut TokioAirPlay2Client<AirPlay2Session, OsRng>,
        has_active_pw_links: bool,
        uses_virtual_sink: bool,
        allow_silence_fallback: bool,
        shared: &SharedEngineState,
        session_id: u64,
        stop: &SessionStop,
    ) -> bool {
        consume_notify_permit(&self.audio_notify);
        if self.audio_ring.len() > MAX_LIVE_AUDIO_RING_FRAMES {
            let dropped = self
                .audio_ring
                .trim_oldest_keeping(LIVE_AUDIO_TRIM_KEEP_FRAMES);
            if dropped > 0 {
                client.protocol_mut().notify_audio_frames_dropped(dropped);
            }
        }

        self.audio_batch.clear();
        while self.audio_batch.len() < MAX_AUDIO_DRAIN_PER_BATCH {
            let Some(af) = self.audio_ring.try_pop() else {
                break;
            };
            self.audio_batch.push(af);
        }

        let a_count = self.audio_batch.len();
        let frame_duration_ns = client.protocol().audio_frame_duration_ns();
        let now_audio_ns = client.now_ns();
        for (idx, af) in self.audio_batch.drain(..).enumerate() {
            let rem_after = (a_count - 1 - idx) as u64;
            let frame_now_ns =
                now_audio_ns.saturating_sub(rem_after.saturating_mul(frame_duration_ns));
            if let Err(e) = client.protocol_mut().handle_input(
                frame_now_ns,
                ProtocolInput::EnqueueAudioFrame {
                    payload: &af.payload,
                    is_pcm_s16le: af.format == AudioFormat::PcmS16Le,
                },
                &mut self.local_rng,
            ) {
                self.session_err = Some(format!("Audio framing error: {e}"));
                stop.trigger();
                return false;
            }
        }

        let starvation_window = if !has_active_pw_links {
            SILENCE_UNLINKED_STARVATION
        } else if uses_virtual_sink {
            SILENCE_VIRTUAL_SINK_STARVATION
        } else {
            SILENCE_LINKED_STARVATION
        };

        if a_count > 0 {
            match client.flush_outputs_realtime().await {
                Ok(events) => {
                    if !events.is_empty() {
                        self.handle_events(events, shared, session_id, stop);
                        if stop.is_stopped() {
                            return false;
                        }
                    }
                }
                Err(e) => {
                    self.session_err = Some(format!("Audio transport error: {e}"));
                    stop.trigger();
                    return false;
                }
            }
            if !self.audio_ring.is_empty() {
                self.audio_notify.notify_one();
            }
            self.next_silence_at = tokio::time::Instant::now() + starvation_window;
        } else if allow_silence_fallback {
            let now_a = tokio::time::Instant::now();
            if now_a >= self.next_silence_at {
                let now_silence_ns = client.now_ns();
                if let Err(e) = client.protocol_mut().handle_input(
                    now_silence_ns,
                    ProtocolInput::EnqueueAudioFrame {
                        payload: &SILENCE_PCM_FRAME,
                        is_pcm_s16le: true,
                    },
                    &mut self.local_rng,
                ) {
                    self.session_err = Some(format!("Audio framing error: {e}"));
                    stop.trigger();
                    return false;
                }
                match client.flush_outputs_realtime().await {
                    Ok(events) => {
                        if !events.is_empty() {
                            self.handle_events(events, shared, session_id, stop);
                            if stop.is_stopped() {
                                return false;
                            }
                        }
                    }
                    Err(e) => {
                        self.session_err = Some(format!("Audio transport error: {e}"));
                        stop.trigger();
                        return false;
                    }
                }
                self.next_silence_at = if has_active_pw_links {
                    now_a + starvation_window
                } else {
                    let silence_step = Duration::from_nanos(frame_duration_ns);
                    let next_tick = self.next_silence_at + silence_step;
                    if now_a > next_tick + Duration::from_millis(32) {
                        now_a + silence_step
                    } else {
                        next_tick
                    }
                };
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn pump_once(
        &mut self,
        client: &mut TokioAirPlay2Client<AirPlay2Session, OsRng>,
        pipeline: Option<&LinuxCastPipeline>,
        standalone_audio: Option<&PipeWireAudioCapture>,
        forward_video: bool,
        shared: &SharedEngineState,
        session_id: u64,
        stop: &SessionStop,
    ) {
        let (has_active_pw_links, uses_virtual_sink, allow_silence_fallback) =
            if let Some(pipe) = pipeline {
                (
                    pipe.audio_links_and_peak().0 > 0,
                    pipe.uses_virtual_sink_audio(),
                    true,
                )
            } else if let Some(audio) = standalone_audio {
                (
                    audio.active_link_count() > 0,
                    audio.uses_virtual_sink(),
                    !audio.uses_silence_pacing(),
                )
            } else {
                (true, true, true)
            };
        if let Some(cur_nid) = pipeline
            .map(LinuxCastPipeline::virtual_sink_node_id)
            .or_else(|| standalone_audio.map(PipeWireAudioCapture::virtual_sink_node_id))
        {
            if cur_nid != self.last_synced_sink_node_id {
                self.last_synced_sink_node_id = cur_nid;
                sync_virtual_sink_node_id(shared, session_id, &self.event_tx, cur_nid);
            }
        }

        // 1. Drain ready audio frames first with bounded ring latency (never injecting competing
        //    silence while `throwbeam_virtual_sink` or standalone silence pacing is actively driving).
        if !self
            .drain_audio_batch(
                client,
                has_active_pw_links,
                uses_virtual_sink,
                allow_silence_fallback,
                shared,
                session_id,
                stop,
            )
            .await
        {
            return;
        }

        // 2. Drain lock-free video ring zero-copy in strict encode order via non-blocking
        //    `flush_outputs_realtime()`, fast-forwarding to any queued IDR (or requesting a fresh IDR
        //    on severe > 133 ms Wi-Fi stalls) so `VideoTcp` backpressure NEVER blocks `AudioDataUdp`.
        if forward_video {
            if !client.has_pending_video_tx() {
                consume_notify_permit(&self.video_notify);
            }
            let (_trimmed, needs_kf) = self.video_ring.trim_for_low_latency(4, 12);
            if needs_kf {
                self.keyframe_requested.store(true, Ordering::Release);
                self.awaiting_idr = true;
            }

            let mut v_count = 0usize;
            while v_count < 4 && !client.has_pending_video_tx() {
                let now = client.now_ns();
                let awaiting_idr = &mut self.awaiting_idr;
                let latest_avcc = &self.latest_avcc;
                let avcc_generation = &self.avcc_generation;
                let last_sent_avcc = &mut self.last_sent_avcc;
                let seen_avcc_gen = &mut self.seen_avcc_gen;
                let local_rng = &mut self.local_rng;
                let popped = self.video_ring.pop_with_slice(|desc, slice| {
                    if *awaiting_idr && !desc.is_keyframe {
                        return Ok(false);
                    }
                    *awaiting_idr = false;
                    if desc.width > 0 && desc.height > 0 {
                        client
                            .protocol_mut()
                            .set_source_dimensions(desc.width, desc.height);
                    }
                    if desc.is_keyframe {
                        if let Some(avcc) = LinuxCastPipeline::poll_avcc_if_changed(
                            avcc_generation,
                            latest_avcc,
                            seen_avcc_gen,
                        ) {
                            *last_sent_avcc = Some(avcc);
                        } else if last_sent_avcc.is_none() {
                            *last_sent_avcc = latest_avcc
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                        }
                        if let Some(avcc) = last_sent_avcc.as_deref() {
                            client.protocol_mut().send_codec_data_for_pts(
                                now,
                                desc.pts_ns,
                                avcc,
                            )?;
                        }
                    }
                    client
                        .protocol_mut()
                        .handle_input(
                            now,
                            ProtocolInput::EnqueueVideoFrame {
                                payload: slice,
                                is_keyframe: desc.is_keyframe,
                                pts_ns: desc.pts_ns,
                                width: desc.width,
                                height: desc.height,
                            },
                            local_rng,
                        )
                        .map(|()| true)
                });

                match popped {
                    Some(Ok(true)) => {
                        v_count += 1;
                        match client.flush_outputs_realtime().await {
                            Ok(events) => {
                                if !events.is_empty() {
                                    self.handle_events(events, shared, session_id, stop);
                                    if stop.is_stopped() {
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                self.session_err = Some(format!("Video transport error: {e}"));
                                stop.trigger();
                                return;
                            }
                        }
                        if !self.audio_ring.is_empty()
                            && !self
                                .drain_audio_batch(
                                    client,
                                    has_active_pw_links,
                                    uses_virtual_sink,
                                    false,
                                    shared,
                                    session_id,
                                    stop,
                                )
                                .await
                        {
                            return;
                        }
                    }
                    Some(Ok(false)) => {
                        self.keyframe_requested.store(true, Ordering::Release);
                    }
                    Some(Err(e)) => {
                        self.session_err = Some(format!("Video framing error: {e}"));
                        stop.trigger();
                        return;
                    }
                    None => break,
                }
            }
            if !self.video_ring.is_empty() && !client.has_pending_video_tx() {
                self.video_notify.notify_one();
            }
        } else {
            consume_notify_permit(&self.video_notify);
            if self.video_ring.drain_all() > 0 {
                self.keyframe_requested.store(true, Ordering::Release);
                self.awaiting_idr = true;
            }
        }

        // 3. Sync lock-free atomic counters at 4 Hz (`250 ms`), while throttling `/proc/net/wireless`
        //    syscalls to once every `2 seconds` (every 8th tick) and skipping redundant `meta` locks.
        let now_inst = tokio::time::Instant::now();
        if now_inst >= self.next_sync_at {
            let v_stats = client.protocol().video_stats();
            let a_stats = client.protocol().audio_stats();
            let fb_count = client.protocol().rtsp().map_or(0, |r| r.feedback_count());
            self.telemetry
                .video_frames_sent
                .store(v_stats.frames_sent, Ordering::Relaxed);
            self.telemetry
                .video_bytes_sent
                .store(v_stats.bytes_sent, Ordering::Relaxed);
            self.telemetry
                .audio_packets_sent
                .store(a_stats.packets_sent, Ordering::Relaxed);
            self.telemetry
                .audio_nacks_received
                .store(a_stats.nacks_received, Ordering::Relaxed);
            self.telemetry
                .audio_retransmits_sent
                .store(a_stats.retransmits_sent, Ordering::Relaxed);
            self.telemetry
                .feedback_heartbeats_sent
                .store(fb_count, Ordering::Relaxed);
            if let Some(pipe) = pipeline {
                let (audio_links, audio_peak) = pipe.audio_links_and_peak();
                self.telemetry
                    .audio_active_links
                    .store(audio_links, Ordering::Relaxed);
                self.telemetry
                    .audio_peak_level_permille
                    .store(audio_peak, Ordering::Relaxed);
            } else if let Some(audio) = standalone_audio {
                self.telemetry
                    .audio_active_links
                    .store(audio.active_link_count() as u32, Ordering::Relaxed);
                self.telemetry
                    .audio_peak_level_permille
                    .store(audio.peak_level_permille(), Ordering::Relaxed);
            }
            self.wifi_tick_counter = self.wifi_tick_counter.wrapping_add(1);
            if self.wifi_tick_counter >= WIFI_PROC_POLL_EVERY_TICKS {
                self.wifi_tick_counter = 0;
                let wifi = WifiLinkMetrics::read_from_proc();
                self.telemetry.record_wifi(&wifi);
            }
            if let Some(pipe) = pipeline {
                if !pipe.is_audio_only() {
                    let sample = self.build_abr_sample(&v_stats, &a_stats, fb_count);
                    if let Some(new_bitrate_bps) =
                        pipe.observe_transport_stats(client.now_ns(), &sample)
                    {
                        pipe.update_bitrate(new_bitrate_bps);
                    }
                    if shared.current_session_id.load(Ordering::Acquire) == session_id {
                        let mut state = pipe.abr_state();
                        let applied = pipe.current_bitrate_bps();
                        if applied != 0 {
                            state.current_bitrate_bps = applied;
                        }
                        shared.record_abr_state(&state);
                    }
                }
            } else if self.abr.is_some() {
                let sample = self.build_abr_sample(&v_stats, &a_stats, fb_count);
                if let Some(abr) = self.abr.as_mut() {
                    let _ = abr.observe(client.now_ns(), &sample);
                    let state = abr.state();
                    self.telemetry.record_abr_state(&state);
                    if shared.current_session_id.load(Ordering::Acquire) == session_id {
                        shared.record_abr_state(&state);
                    }
                }
            }
            let cur_timing: TimingSyncSnapshot = (
                client.protocol().timing_mode(),
                client.protocol().active_timing_protocol(),
                client.protocol().timing_fallback_reason(),
                client.protocol().clock_id(),
            );
            if cur_timing != self.last_synced_timing {
                self.last_synced_timing = cur_timing;
                if shared.current_session_id.load(Ordering::Acquire) == session_id {
                    let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                    if shared.current_session_id.load(Ordering::Acquire) == session_id {
                        meta.timing_mode = cur_timing.0;
                        meta.timing_protocol = cur_timing.1;
                        meta.timing_fallback_reason = cur_timing.2;
                        meta.clock_id = cur_timing.3;
                        shared.meta_generation.fetch_add(1, Ordering::Release);
                    }
                }
            }
            self.next_sync_at = now_inst + Duration::from_millis(250);
        }
    }

    fn handle_events(
        &mut self,
        events: Vec<SessionEvent>,
        shared: &SharedEngineState,
        session_id: u64,
        stop: &SessionStop,
    ) {
        for ev in events {
            match ev {
                SessionEvent::AuthModeEstablished(mode) => {
                    if shared.current_session_id.load(Ordering::Acquire) == session_id {
                        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                        if shared.current_session_id.load(Ordering::Acquire) == session_id {
                            meta.auth_mode = Some(mode);
                            shared.meta_generation.fetch_add(1, Ordering::Release);
                        }
                    }
                }
                SessionEvent::TimingNegotiated { mode, clock_id } => {
                    let proto = Some(TimingProtocol::from_timing_mode(mode));
                    self.last_synced_timing.0 = Some(mode);
                    self.last_synced_timing.1 = proto;
                    self.last_synced_timing.3 = clock_id;
                    if shared.current_session_id.load(Ordering::Acquire) == session_id {
                        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                        if shared.current_session_id.load(Ordering::Acquire) == session_id {
                            meta.timing_mode = Some(mode);
                            meta.timing_protocol = proto;
                            meta.clock_id = clock_id;
                            shared.meta_generation.fetch_add(1, Ordering::Release);
                        }
                    }
                }
                SessionEvent::Torndown => {
                    stop.trigger();
                }
                _ => {}
            }
        }
    }

    fn handle_step_result(
        &mut self,
        res: Result<ClientStepWake, CoreError>,
        shared: &SharedEngineState,
        session_id: u64,
        stop: &SessionStop,
    ) {
        match res {
            Ok(ClientStepWake::Events(events)) => {
                self.handle_events(events, shared, session_id, stop);
            }
            Ok(_) => {}
            Err(e) => {
                self.session_err = Some(format!("Transport error: {e}"));
                stop.trigger();
            }
        }
    }
}

/// Runs `pipeline.set_capture_mode(...)` concurrently with audio/video/RTSP pumping so an
/// interactive GNOME portal dialog (such as `Share Single Window…`) never stalls AirPlay 2
/// `/feedback` heartbeats, PTP sync, audio, or the currently active video stream.
#[allow(clippy::too_many_arguments)]
async fn switch_pipeline_capture_mode(
    pipeline: &mut LinuxCastPipeline,
    target_mode: CaptureTargetMode,
    use_restore_token: bool,
    forward_old_video: bool,
    pump: &mut StreamPumpCtx,
    client: &mut TokioAirPlay2Client<AirPlay2Session, OsRng>,
    shared: &SharedEngineState,
    session_id: u64,
    stop: &SessionStop,
) -> Option<Result<(), CoreError>> {
    let swap_fut = pipeline.set_capture_mode(target_mode, use_restore_token);
    tokio::pin!(swap_fut);

    loop {
        if stop.is_stopped() || client.protocol().is_closed() {
            return None;
        }
        pump.pump_once(
            client,
            None,
            None,
            forward_old_video,
            shared,
            session_id,
            stop,
        )
        .await;
        if stop.is_stopped() || client.protocol().is_closed() {
            return None;
        }

        let deadline = pump.next_sync_at.min(pump.next_silence_at);
        tokio::select! {
            biased;
            _ = stop.wait() => return None,
            res = &mut swap_fut => return Some(res),
            step_res = client.step_with_notifiers(
                &pump.audio_notify,
                &pump.video_notify,
                Some(deadline),
            ) => {
                pump.handle_step_result(step_res, shared, session_id, stop);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_cast_session(
    session_id: u64,
    req: StartCastRequest,
    shared: Arc<SharedEngineState>,
    stop: Arc<SessionStop>,
    mut pin_rx: mpsc::UnboundedReceiver<String>,
    mut ctrl_rx: mpsc::UnboundedReceiver<LiveControlCommand>,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
    is_same_device_handoff: bool,
) {
    let _active_endpoint_guard = ActiveEndpointGuard::new(Arc::clone(&shared), session_id);
    if stop.is_stopped() {
        update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
        emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
        return;
    }

    // When handing off between Audio-Only and Video on the same receiver immediately after
    // tearing down a live session, give tvOS & PipeWire a brief cancellable settle window before
    // opening a new TCP control connection or recreating `throwbeam_virtual_sink`.
    if is_same_device_handoff {
        tokio::select! {
            biased;
            _ = stop.wait() => {
                update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
                emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
                return;
            }
            _ = tokio::time::sleep(SAME_DEVICE_HANDOFF_SETTLE_DELAY) => {}
        }
    }

    let mut device = req.device;
    // If the target came from multicast mDNS (`realtime_audio_formats == 0`), run a fast bounded
    // `GET /info` probe (~600 ms) BEFORE starting PipeWire capture so `realtime_audio_formats`
    // (`48 kHz` vs `44.1 kHz`), `keepAliveSendStatsAsBody`, and `max_display_mode` are merged first.
    if device.realtime_audio_formats == 0 {
        let addr_str = format!("{}:{}", device.ip, device.port);
        let probe_res = tokio::select! {
            biased;
            _ = stop.wait() => None,
            res = probe_direct_ip_async(&addr_str, Duration::from_millis(600)) => Some(res),
        };
        if stop.is_stopped() {
            update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
        if let Some(Ok(probed)) = probe_res {
            device.merge_from(&probed);
        }
    }

    let target_name = friendly_device_name(&device);
    let is_audio_only = req.capture_mode.is_audio_only() || device.is_audio_only();
    let mut active_capture_mode = if is_audio_only {
        CaptureModeChoice::AudioOnly
    } else {
        req.capture_mode
    };
    if is_audio_only && !req.capture_mode.is_audio_only() {
        if shared.current_session_id.load(Ordering::Acquire) == session_id {
            let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
            if shared.current_session_id.load(Ordering::Acquire) == session_id {
                meta.active_mode = CaptureModeChoice::AudioOnly;
                meta.audio_only = true;
                meta.fps = 0;
                meta.encoder_label = "Audio Only".to_string();
                shared.meta_generation.fetch_add(1, Ordering::Release);
            }
        }
        emit_session_event(
            &shared,
            session_id,
            &event_tx,
            EngineEvent::CaptureModeChanged(CaptureModeChoice::AudioOnly),
        );
    }

    // Anchor shared CLOCK_MONOTONIC epoch for capture + TokioAirPlay2Client
    let client_epoch = tokio::time::Instant::now();
    let clock_base = Arc::new(MonotonicClockBase::now());

    if is_audio_only {
        run_audio_only_session(
            session_id,
            device,
            target_name,
            req.require_verified_pairing,
            req.share_now_playing,
            is_same_device_handoff,
            client_epoch,
            clock_base,
            shared,
            stop,
            pin_rx,
            ctrl_rx,
            event_tx,
        )
        .await;
        return;
    }

    let pipeline_cfg = LinuxCastPipelineConfig {
        capture_mode: active_capture_mode.to_capture_target_mode(),
        audio_target: Some(AudioIsolationTarget::SystemMix {
            mute_local_speakers: true,
        }),
        audio_sample_rate: device.preferred_realtime_sample_rate(),
        encoder_preference: EncoderPreference::Auto,
        fps: req.quality_preset.target_fps(),
        static_keepalive_interval: Duration::from_millis(100),
        override_canvas: None,
        use_restore_token: active_capture_mode != CaptureModeChoice::SingleWindow,
        virtual_sink_description: Some(format!("ThrowBeam ({target_name})")),
    };

    let start_res = tokio::select! {
        biased;
        _ = stop.wait() => None,
        res = LinuxCastPipeline::start_with_quality(
            pipeline_cfg,
            req.quality_preset,
            None,
            Arc::clone(&clock_base),
        ) => Some(res),
    };

    let mut pipeline = match start_res {
        None => {
            update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
        Some(Ok(p)) => p,
        Some(Err(e)) => {
            if is_user_portal_cancel(&e) {
                update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
            } else {
                let msg = format!("Capture failed: {e}");
                update_phase(
                    &shared,
                    session_id,
                    &event_tx,
                    SessionPhase::Error(msg),
                    None,
                );
            }
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
    };

    let (canvas_w, canvas_h) = pipeline.canvas_dimensions();
    if shared.current_session_id.load(Ordering::Acquire) == session_id {
        let mut initial_abr = pipeline.abr_state();
        let applied_bps = pipeline.current_bitrate_bps();
        if applied_bps != 0 {
            initial_abr.current_bitrate_bps = applied_bps;
        }
        shared.record_abr_state(&initial_abr);
        let mut t_guard = shared.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        *t_guard = Some(Arc::clone(pipeline.telemetry()));
        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        if shared.current_session_id.load(Ordering::Acquire) == session_id {
            meta.backend = pipeline.active_backend();
            meta.encoder_label = pipeline.encoder_label().to_string();
            meta.fps = pipeline.fps();
            meta.quality_preset = pipeline.quality_preset();
            shared.meta_generation.fetch_add(1, Ordering::Release);
        }
    }

    update_phase(
        &shared,
        session_id,
        &event_tx,
        SessionPhase::Connecting,
        Some(target_name.clone()),
    );

    let vault_path = CredentialVault::default_path_checked().ok();
    let mut vault = vault_path
        .as_deref()
        .and_then(|p| CredentialVault::load(p).ok())
        .unwrap_or_default();
    let endpoint_alias = format!("{}:{}", device.ip, device.port);

    let stored_cred = vault
        .get(&device.id)
        .or_else(|| vault.get(&endpoint_alias))
        .cloned();
    let auth =
        recommended_auth_strategy_with_policy(&device, stored_cred, req.require_verified_pairing);

    let initial_timing_pref =
        shared.resolve_initial_timing_preference(&device, TimingProtocolPreference::from_env());

    let handshake = connect_and_drive_handshake_with_handoff(
        &device,
        auth,
        req.require_verified_pairing,
        initial_timing_pref,
        SessionStreamMode::VideoAndAudio,
        canvas_w,
        canvas_h,
        client_epoch,
        HandshakeTimeouts::DEFAULT,
        is_same_device_handoff.then_some(SAME_DEVICE_HANDOFF_RETRY_BACKOFF),
        &stop,
        &mut pin_rx,
        || {
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::WaitingPin {
                    device_name: target_name.clone(),
                },
                Some(target_name.clone()),
            );
            emit_session_event(
                &shared,
                session_id,
                &event_tx,
                EngineEvent::PinRequired {
                    device_name: target_name.clone(),
                },
            );
        },
        || {
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::Connecting,
                Some(target_name.clone()),
            );
        },
        |mut cred| {
            cred.device_name = target_name.clone();
            vault.put(cred.clone(), Some(&endpoint_alias));
            if device.id != cred.device_id {
                vault.put(cred, Some(&device.id));
            }
            if let Some(ref vp) = vault_path {
                let _ = vault.save(vp);
            }
            emit_session_event(
                &shared,
                session_id,
                &event_tx,
                EngineEvent::CredentialsChanged,
            );
        },
        || {
            shared.record_ptp_fallback_device(&device.id);
        },
    )
    .await;

    let (mut client, video_cipher, auth_mode) = match handshake {
        HandshakeOutcome::Ready(connected) => (
            connected.client,
            connected.video_cipher,
            connected.auth_mode,
        ),
        HandshakeOutcome::Cancelled => {
            pipeline.stop().await;
            update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
        HandshakeOutcome::IdentityMismatch(msg) => {
            eprintln!("[ThrowBeam][gui] receiver identity verification mismatch: {msg}");
            pipeline.stop().await;
            if shared.current_session_id.load(Ordering::Acquire) == session_id {
                let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                if shared.current_session_id.load(Ordering::Acquire) == session_id {
                    meta.status_notice = Some(StatusNotice::IdentityMismatch {
                        device_id: device.id.clone(),
                        endpoint_alias: endpoint_alias.clone(),
                        device_name: target_name.clone(),
                    });
                    shared.meta_generation.fetch_add(1, Ordering::Release);
                }
            }
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::Error(msg),
                None,
            );
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
        HandshakeOutcome::Error(msg) => {
            eprintln!("[ThrowBeam][gui] handshake failed: {msg}");
            pipeline.stop().await;
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::Error(msg),
                None,
            );
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
    };

    let negotiated_timing: TimingSyncSnapshot = (
        client.protocol().timing_mode(),
        client.protocol().active_timing_protocol(),
        client.protocol().timing_fallback_reason(),
        client.protocol().clock_id(),
    );
    let negotiated_audio = client.protocol().negotiated_audio_codec();
    let gain_boost = client.protocol().config().apply_tv_loudness_gain;
    let effective_auth_mode = auth_mode.or_else(|| client.protocol().auth_mode());
    if shared.current_session_id.load(Ordering::Acquire) == session_id {
        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        if shared.current_session_id.load(Ordering::Acquire) == session_id {
            meta.video_cipher = video_cipher;
            meta.auth_mode = effective_auth_mode;
            meta.timing_mode = negotiated_timing.0;
            meta.timing_protocol = negotiated_timing.1;
            meta.timing_fallback_reason = negotiated_timing.2;
            meta.clock_id = negotiated_timing.3;
            meta.audio_format = Some(negotiated_audio);
            meta.audio_gain_boost = gain_boost;
            shared.meta_generation.fetch_add(1, Ordering::Release);
        }
    }

    if stop.is_stopped() {
        best_effort_teardown(&mut client, CANCEL_CONNECTING_TEARDOWN_TIMEOUT).await;
        shared.record_teardown_endpoint((device.ip, device.port));
        pipeline.stop().await;
        update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
        emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
        return;
    }

    // If the receiver unexpectedly fell back from 48 kHz to 44.1 kHz during RTSP Phase 2 SETUP,
    // reconfigure PipeWire audio capture to match `session.audio_sample_rate()` BEFORE entering
    // `SessionPhase::Streaming` so the UI never targets a torn-down 48 kHz sink `node_id`!
    let negotiated_sr = client.protocol().audio_sample_rate();
    if pipeline.audio_sample_rate() != negotiated_sr {
        let reconf_res = tokio::select! {
            biased;
            _ = stop.wait() => None,
            res = pipeline.set_audio_sample_rate(negotiated_sr) => Some(res),
        };
        if let Some(Err(e)) = reconf_res {
            eprintln!(
                "[ThrowBeam][gui] warning: failed to reconfigure PipeWire audio capture to {negotiated_sr} Hz: {e}"
            );
        }
    }

    if stop.is_stopped() {
        best_effort_teardown(&mut client, CANCEL_CONNECTING_TEARDOWN_TIMEOUT).await;
        shared.record_teardown_endpoint((device.ip, device.port));
        pipeline.stop().await;
        update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
        emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
        return;
    }

    // Drain any stale pre-handshake audio/video frames accumulated during Pair-Verify + RTSP +
    // cipher probing so live streaming starts with 0 ms ring backlog!
    pipeline.reset_for_streaming_start();
    {
        let v_stats = client.protocol().video_stats();
        let a_stats = client.protocol().audio_stats();
        let fb_count = client.protocol().rtsp().map_or(0, |r| r.feedback_count());
        let wifi_dbm = pipeline.telemetry().wifi_signal_dbm.load(Ordering::Relaxed);
        let wifi_lq = pipeline
            .telemetry()
            .wifi_link_quality
            .load(Ordering::Relaxed);
        let baseline = AdaptiveBitrateSample {
            transport: SinkTransportStats {
                video_frames_sent: v_stats.frames_sent,
                video_keyframes_sent: v_stats.keyframes_sent,
                video_bytes_sent: v_stats.bytes_sent,
                audio_packets_sent: a_stats.packets_sent,
                audio_nacks_received: a_stats.nacks_received,
                audio_retransmits_sent: a_stats.retransmits_sent,
                avg_write_latency_us: 0,
                heartbeats_sent: fb_count,
            },
            rtt_us: None,
            wifi_signal_dbm: (wifi_dbm < 0).then_some(wifi_dbm),
            wifi_link_quality: (wifi_lq > 0).then_some(wifi_lq),
            dropped_video_frames: pipeline.telemetry().ring_overruns.load(Ordering::Relaxed),
            send_queue_depth: pipeline.video_ring().len() as u32,
            send_queue_capacity: 16,
        };
        pipeline.sync_abr_baseline(client.now_ns(), &baseline);
    }
    let initial_sink_node_id = pipeline.virtual_sink_node_id();
    update_phase(
        &shared,
        session_id,
        &event_tx,
        SessionPhase::Streaming,
        Some(target_name.clone()),
    );
    sync_virtual_sink_node_id(&shared, session_id, &event_tx, initial_sink_node_id);

    let source_ended_notify = Arc::clone(pipeline.source_ended_notify());
    let initial_timing: TimingSyncSnapshot = (
        client.protocol().timing_mode(),
        client.protocol().active_timing_protocol(),
        client.protocol().timing_fallback_reason(),
        client.protocol().clock_id(),
    );
    let mut pump = StreamPumpCtx {
        audio_ring: Arc::clone(pipeline.audio_ring()),
        audio_notify: Arc::clone(pipeline.audio_notify()),
        audio_batch: Vec::with_capacity(MAX_AUDIO_DRAIN_PER_BATCH),
        video_ring: Arc::clone(pipeline.video_ring()),
        video_notify: Arc::clone(pipeline.video_notify()),
        keyframe_requested: Arc::clone(pipeline.keyframe_requested_handle()),
        latest_avcc: Arc::clone(pipeline.latest_avcc_handle()),
        avcc_generation: Arc::clone(pipeline.avcc_generation_handle()),
        awaiting_idr: true,
        telemetry: Arc::clone(pipeline.telemetry()),
        abr: None,
        last_sent_avcc: None,
        seen_avcc_gen: 0,
        last_synced_timing: initial_timing,
        last_synced_sink_node_id: initial_sink_node_id,
        event_tx: event_tx.clone(),
        wifi_tick_counter: 0,
        next_sync_at: tokio::time::Instant::now() + Duration::from_millis(250),
        next_silence_at: tokio::time::Instant::now() + SILENCE_VIRTUAL_SINK_STARVATION,
        local_rng: OsRng,
        session_err: None,
    };

    let mut inhibit_guard = if req.inhibit_sleep_while_casting {
        SessionInhibitGuard::acquire_best_effort(None, DEFAULT_INHIBIT_REASON).await
    } else {
        SessionInhibitGuard::inactive()
    };
    let mut lock_monitor = if req.stop_mirror_on_screen_lock {
        ScreenLockMonitor::start(None).await
    } else {
        ScreenLockMonitor::inactive()
    };
    let mut lock_monitor_active = lock_monitor.is_active();
    let mut stopped_by_screen_lock = false;

    if lock_monitor_active && lock_monitor.is_locked() {
        eprintln!("[ThrowBeam][gui] desktop screen already locked — stopping video cast");
        stopped_by_screen_lock = true;
        stop.trigger();
    }

    while !stop.is_stopped() && !client.protocol().is_closed() {
        // 0a. Process any pending explicit live capture-mode / quality / volume / guard commands first
        while let Ok(cmd) = ctrl_rx.try_recv() {
            handle_live_control_command(
                cmd,
                &mut pipeline,
                &mut active_capture_mode,
                &mut pump,
                &mut client,
                &mut inhibit_guard,
                &mut lock_monitor,
                &mut lock_monitor_active,
                &stop,
                &shared,
                session_id,
                &event_tx,
            )
            .await;
            if stop.is_stopped() || client.protocol().is_closed() {
                break;
            }
        }
        if stop.is_stopped() || client.protocol().is_closed() {
            break;
        }

        if lock_monitor_active {
            while let Some(ev) = lock_monitor.try_recv() {
                if matches!(ev, ScreenLockEvent::Locked) {
                    eprintln!(
                        "[ThrowBeam][gui] screen lock detected — stopping video cast for privacy"
                    );
                    stopped_by_screen_lock = true;
                    stop.trigger();
                    break;
                }
            }
            if stop.is_stopped() {
                break;
            }
        }

        // 0b. If a shared Single Window was closed in GNOME, gracefully fall back to Mirror Display!
        if pipeline.is_video_source_ended() {
            handle_video_source_ended(
                &mut pipeline,
                &mut active_capture_mode,
                &mut pump,
                &mut client,
                &stop,
                &shared,
                session_id,
                &event_tx,
            )
            .await;
            if stop.is_stopped() || client.protocol().is_closed() {
                break;
            }
        }

        // 1-3. Pump lock-free audio/silence, zero-copy H.264 video, ABR, and 4 Hz telemetry
        pump.pump_once(
            &mut client,
            Some(&pipeline),
            None,
            true,
            &shared,
            session_id,
            &stop,
        )
        .await;
        if stop.is_stopped() || client.protocol().is_closed() {
            break;
        }

        let deadline = pump.next_sync_at.min(pump.next_silence_at);
        tokio::select! {
            biased;
            _ = stop.wait() => break,
            maybe_lock = lock_monitor.next_event(), if lock_monitor_active => {
                match maybe_lock {
                    Some(ScreenLockEvent::Locked) => {
                        eprintln!("[ThrowBeam][gui] screen lock detected — stopping video cast for privacy");
                        stopped_by_screen_lock = true;
                        stop.trigger();
                        break;
                    }
                    Some(ScreenLockEvent::Unlocked) => {}
                    None => {
                        lock_monitor_active = false;
                    }
                }
            }
            Some(cmd) = ctrl_rx.recv() => {
                handle_live_control_command(
                    cmd,
                    &mut pipeline,
                    &mut active_capture_mode,
                    &mut pump,
                    &mut client,
                    &mut inhibit_guard,
                    &mut lock_monitor,
                    &mut lock_monitor_active,
                    &stop,
                    &shared,
                    session_id,
                    &event_tx,
                )
                .await;
            }
            _ = wait_for_source_ended(&source_ended_notify, || pipeline.is_video_source_ended()) => {
                handle_video_source_ended(
                    &mut pipeline,
                    &mut active_capture_mode,
                    &mut pump,
                    &mut client,
                    &stop,
                    &shared,
                    session_id,
                    &event_tx,
                )
                .await;
            }
            res = client.step_with_notifiers(
                &pump.audio_notify,
                &pump.video_notify,
                Some(deadline),
            ) => {
                pump.handle_step_result(res, &shared, session_id, &stop);
            }
        }
    }

    // Release sleep inhibition & lock-screen monitor concurrently on stop/error.
    tokio::join!(inhibit_guard.release(), lock_monitor.stop());

    // Cooperative Dual TEARDOWN (crisp 800 ms deadline on same-device handoff so `pipeline.stop()`
    // always completes well inside `PREV_SESSION_DRAIN_TIMEOUT`; 1.2 s for normal Stop / Quit).
    update_phase(&shared, session_id, &event_tx, SessionPhase::Stopping, None);
    let teardown_budget = if stop.is_same_device_handoff() {
        HANDOFF_TEARDOWN_TIMEOUT
    } else {
        NORMAL_TEARDOWN_TIMEOUT
    };
    let td_deadline = tokio::time::Instant::now() + teardown_budget;
    if matches!(
        tokio::time::timeout_at(td_deadline, client.request_teardown()).await,
        Ok(Ok(_))
    ) {
        while !client.protocol().is_closed() && tokio::time::Instant::now() < td_deadline {
            match tokio::time::timeout_at(td_deadline, client.step()).await {
                Ok(Ok(evs)) => {
                    if evs.iter().any(|e| matches!(e, SessionEvent::Torndown)) {
                        break;
                    }
                }
                _ => break,
            }
        }
    }
    shared.record_teardown_endpoint((device.ip, device.port));

    pipeline.stop().await;

    if stopped_by_screen_lock && shared.current_session_id.load(Ordering::Acquire) == session_id {
        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        if shared.current_session_id.load(Ordering::Acquire) == session_id {
            meta.status_notice = Some(StatusNotice::StoppedOnScreenLock);
            shared.meta_generation.fetch_add(1, Ordering::Release);
        }
    }

    let final_phase = match &pump.session_err {
        Some(err) => SessionPhase::Error(err.clone()),
        None => SessionPhase::Idle,
    };
    update_phase(&shared, session_id, &event_tx, final_phase, None);
    emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
}

/// Forwards a sanitized MPRIS2 [`NowPlayingUpdate`] to the remote receiver over encrypted RTSP
/// `SET_PARAMETER` (`NowPlayingMetadata`, `MIME_IMAGE_PNG` cover art, and microsecond playback
/// progress) and updates `InspectorSnapshot::now_playing_line`.
#[allow(clippy::too_many_arguments)]
async fn apply_mpris_now_playing_update(
    update: NowPlayingUpdate,
    client: &mut TokioAirPlay2Client<AirPlay2Session, OsRng>,
    pump: &mut StreamPumpCtx,
    last_sent_meta: &mut Option<NowPlayingMetadata>,
    last_sent_artwork: &mut Option<Vec<u8>>,
    shared: &SharedEngineState,
    session_id: u64,
    stop: &SessionStop,
    event_tx: &mpsc::UnboundedSender<EngineEvent>,
) {
    let display_line = if update.playing || !update.title.is_empty() || !update.artist.is_empty() {
        format_now_playing_line(&update.title, &update.artist)
    } else {
        None
    };

    if shared.current_session_id.load(Ordering::Acquire) == session_id {
        let changed = {
            let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
            if shared.current_session_id.load(Ordering::Acquire) == session_id
                && meta.now_playing_line != display_line
            {
                meta.now_playing_line = display_line;
                shared.meta_generation.fetch_add(1, Ordering::Release);
                true
            } else {
                false
            }
        };
        if changed {
            emit_session_event(shared, session_id, event_tx, EngineEvent::StatusChanged);
        }
    }

    if !update.title.is_empty() || !update.artist.is_empty() || !update.album.is_empty() {
        let mut meta = NowPlayingMetadata::new(update.title);
        if !update.artist.is_empty() {
            meta = meta.with_artist(update.artist);
        }
        if !update.album.is_empty() {
            meta = meta.with_album(update.album);
        }
        if last_sent_meta.as_ref() != Some(&meta) {
            match client.set_now_playing_metadata(&meta).await {
                Ok(events) => {
                    *last_sent_meta = Some(meta);
                    if !events.is_empty() {
                        pump.handle_events(events, shared, session_id, stop);
                    }
                }
                Err(e) => {
                    eprintln!("[ThrowBeam][gui] now-playing metadata update ignored: {e}");
                }
            }
        }
    }

    if let Some(png_bytes) = update.artwork_png {
        if !png_bytes.is_empty() && last_sent_artwork.as_deref() != Some(png_bytes.as_slice()) {
            match client.set_artwork(MIME_IMAGE_PNG, &png_bytes).await {
                Ok(events) => {
                    *last_sent_artwork = Some(png_bytes);
                    if !events.is_empty() {
                        pump.handle_events(events, shared, session_id, stop);
                    }
                }
                Err(e) => {
                    eprintln!("[ThrowBeam][gui] now-playing artwork update ignored: {e}");
                }
            }
        }
    }

    if update.length_us > 0 {
        let pos_us = u64::try_from(update.position_us.max(0)).unwrap_or(0);
        let len_us = u64::try_from(update.length_us.max(0)).unwrap_or(0);
        match client.set_playback_progress_us(pos_us, len_us).await {
            Ok(events) => {
                if !events.is_empty() {
                    pump.handle_events(events, shared, session_id, stop);
                }
            }
            Err(e) => {
                eprintln!("[ThrowBeam][gui] playback progress update ignored: {e}");
            }
        }
    }
}

/// Runs a pure Audio-Only session (`AirPlay2SessionConfig::new_audio_only` + standalone
/// `PipeWireAudioCapture::start_standalone` backed by ThrowBeam's virtual output sink
/// `throwbeam_virtual_sink`) with ZERO Wayland ScreenCast portal prompt and ZERO video encoder.
#[allow(clippy::too_many_arguments)]
async fn run_audio_only_session(
    session_id: u64,
    device: DiscoveredDevice,
    target_name: String,
    require_verified_pairing: bool,
    share_now_playing: bool,
    is_same_device_handoff: bool,
    client_epoch: tokio::time::Instant,
    clock_base: Arc<MonotonicClockBase>,
    shared: Arc<SharedEngineState>,
    stop: Arc<SessionStop>,
    mut pin_rx: mpsc::UnboundedReceiver<String>,
    mut ctrl_rx: mpsc::UnboundedReceiver<LiveControlCommand>,
    event_tx: mpsc::UnboundedSender<EngineEvent>,
) {
    update_phase(
        &shared,
        session_id,
        &event_tx,
        SessionPhase::Connecting,
        Some(target_name.clone()),
    );

    let vault_path = CredentialVault::default_path_checked().ok();
    let mut vault = vault_path
        .as_deref()
        .and_then(|p| CredentialVault::load(p).ok())
        .unwrap_or_default();
    let endpoint_alias = format!("{}:{}", device.ip, device.port);
    let stored_cred = vault
        .get(&device.id)
        .or_else(|| vault.get(&endpoint_alias))
        .cloned();
    let auth =
        recommended_auth_strategy_with_policy(&device, stored_cred, require_verified_pairing);
    let initial_timing_pref =
        shared.resolve_initial_timing_preference(&device, TimingProtocolPreference::from_env());

    let handshake = connect_and_drive_handshake_with_handoff(
        &device,
        auth,
        require_verified_pairing,
        initial_timing_pref,
        SessionStreamMode::AudioOnly,
        0,
        0,
        client_epoch,
        HandshakeTimeouts::DEFAULT,
        is_same_device_handoff.then_some(SAME_DEVICE_HANDOFF_RETRY_BACKOFF),
        &stop,
        &mut pin_rx,
        || {
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::WaitingPin {
                    device_name: target_name.clone(),
                },
                Some(target_name.clone()),
            );
            emit_session_event(
                &shared,
                session_id,
                &event_tx,
                EngineEvent::PinRequired {
                    device_name: target_name.clone(),
                },
            );
        },
        || {
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::Connecting,
                Some(target_name.clone()),
            );
        },
        |mut cred| {
            cred.device_name = target_name.clone();
            vault.put(cred.clone(), Some(&endpoint_alias));
            if device.id != cred.device_id {
                vault.put(cred, Some(&device.id));
            }
            if let Some(ref vp) = vault_path {
                let _ = vault.save(vp);
            }
            emit_session_event(
                &shared,
                session_id,
                &event_tx,
                EngineEvent::CredentialsChanged,
            );
        },
        || {
            shared.record_ptp_fallback_device(&device.id);
        },
    )
    .await;

    let (mut client, auth_mode) = match handshake {
        HandshakeOutcome::Ready(connected) => (connected.client, connected.auth_mode),
        HandshakeOutcome::Cancelled => {
            update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
        HandshakeOutcome::IdentityMismatch(msg) => {
            eprintln!("[ThrowBeam][gui] receiver identity verification mismatch: {msg}");
            if shared.current_session_id.load(Ordering::Acquire) == session_id {
                let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                if shared.current_session_id.load(Ordering::Acquire) == session_id {
                    meta.status_notice = Some(StatusNotice::IdentityMismatch {
                        device_id: device.id.clone(),
                        endpoint_alias: endpoint_alias.clone(),
                        device_name: target_name.clone(),
                    });
                    shared.meta_generation.fetch_add(1, Ordering::Release);
                }
            }
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::Error(msg),
                None,
            );
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
        HandshakeOutcome::Error(msg) => {
            eprintln!("[ThrowBeam][gui] handshake failed: {msg}");
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::Error(msg),
                None,
            );
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
    };

    if stop.is_stopped() {
        best_effort_teardown(&mut client, CANCEL_CONNECTING_TEARDOWN_TIMEOUT).await;
        shared.record_teardown_endpoint((device.ip, device.port));
        update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
        emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
        return;
    }

    let negotiated_sr = client.protocol().audio_sample_rate();
    let telemetry = EngineTelemetry::new();
    telemetry.audio_only_mode.store(true, Ordering::Relaxed);
    let wifi = WifiLinkMetrics::read_from_proc();
    telemetry.record_wifi(&wifi);

    let audio_ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
    let audio_notify = Arc::new(Notify::new());
    let video_ring = Arc::new(FramePoolRingBuffer::<16>::new(64));
    let video_notify = Arc::new(Notify::new());

    let audio_cfg = build_audio_only_capture_config(&target_name, negotiated_sr);
    let pw_clock = Arc::clone(&clock_base);
    let pw_ring = Arc::clone(&audio_ring);
    let pw_notify = Arc::clone(&audio_notify);

    let mut pw_start_handle = tokio::task::spawn_blocking(move || {
        PipeWireAudioCapture::start_standalone(audio_cfg, pw_clock, pw_ring, pw_notify, None, None)
    });
    let capture_res = tokio::select! {
        biased;
        _ = stop.wait() => None,
        res = &mut pw_start_handle => Some(res),
    };

    let mut pw_audio = match capture_res {
        None => {
            best_effort_teardown(&mut client, CANCEL_CONNECTING_TEARDOWN_TIMEOUT).await;
            shared.record_teardown_endpoint((device.ip, device.port));
            // Wait briefly for any in-flight `start_standalone` blocking call to finish and stop
            // its virtual sink cleanly before returning so an incoming Video session cannot race
            // with an orphaned `throwbeam_virtual_sink`.
            if let Ok(Ok(Ok(mut cap))) =
                tokio::time::timeout(Duration::from_millis(1200), pw_start_handle).await
            {
                let _ = tokio::task::spawn_blocking(move || {
                    cap.stop();
                })
                .await;
            }
            update_phase(&shared, session_id, &event_tx, SessionPhase::Idle, None);
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
        Some(Ok(Ok(capture))) => capture,
        Some(Ok(Err(e))) => {
            best_effort_teardown(&mut client, CANCEL_CONNECTING_TEARDOWN_TIMEOUT).await;
            shared.record_teardown_endpoint((device.ip, device.port));
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::Error(format!("Audio capture failed: {e}")),
                None,
            );
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
        Some(Err(e)) => {
            best_effort_teardown(&mut client, CANCEL_CONNECTING_TEARDOWN_TIMEOUT).await;
            shared.record_teardown_endpoint((device.ip, device.port));
            update_phase(
                &shared,
                session_id,
                &event_tx,
                SessionPhase::Error(format!("Audio capture task failed: {e}")),
                None,
            );
            emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
            return;
        }
    };
    if pw_audio.uses_virtual_sink() {
        pw_audio.reassert_virtual_sink();
    }
    let _ = audio_ring.drain_all();
    consume_notify_permit(&audio_notify);

    let negotiated_timing: TimingSyncSnapshot = (
        client.protocol().timing_mode(),
        client.protocol().active_timing_protocol(),
        client.protocol().timing_fallback_reason(),
        client.protocol().clock_id(),
    );
    let negotiated_audio = client.protocol().negotiated_audio_codec();
    let gain_boost = client.protocol().config().apply_tv_loudness_gain;
    let effective_auth_mode = auth_mode.or_else(|| client.protocol().auth_mode());
    if shared.current_session_id.load(Ordering::Acquire) == session_id {
        shared.reset_abr_state();
        let mut t_guard = shared.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        *t_guard = Some(Arc::clone(&telemetry));
        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
        if shared.current_session_id.load(Ordering::Acquire) == session_id {
            meta.audio_only = true;
            meta.active_mode = CaptureModeChoice::AudioOnly;
            meta.backend = None;
            meta.encoder_label = "Audio Only".to_string();
            meta.video_cipher = None;
            meta.auth_mode = effective_auth_mode;
            meta.timing_mode = negotiated_timing.0;
            meta.timing_protocol = negotiated_timing.1;
            meta.timing_fallback_reason = negotiated_timing.2;
            meta.clock_id = negotiated_timing.3;
            meta.fps = 0;
            meta.audio_format = Some(negotiated_audio);
            meta.audio_gain_boost = gain_boost;
            meta.now_playing_line = None;
            shared.meta_generation.fetch_add(1, Ordering::Release);
        }
    }

    let initial_sink_node_id = pw_audio.virtual_sink_node_id();
    update_phase(
        &shared,
        session_id,
        &event_tx,
        SessionPhase::Streaming,
        Some(target_name.clone()),
    );
    sync_virtual_sink_node_id(&shared, session_id, &event_tx, initial_sink_node_id);

    let mut pump = StreamPumpCtx {
        audio_ring,
        audio_notify,
        audio_batch: Vec::with_capacity(MAX_AUDIO_DRAIN_PER_BATCH),
        video_ring,
        video_notify,
        keyframe_requested: Arc::new(AtomicBool::new(false)),
        latest_avcc: Arc::new(Mutex::new(None)),
        avcc_generation: Arc::new(AtomicU64::new(0)),
        awaiting_idr: false,
        telemetry,
        abr: None,
        last_sent_avcc: None,
        seen_avcc_gen: 0,
        last_synced_timing: negotiated_timing,
        last_synced_sink_node_id: initial_sink_node_id,
        event_tx: event_tx.clone(),
        wifi_tick_counter: 0,
        next_sync_at: tokio::time::Instant::now() + Duration::from_millis(250),
        next_silence_at: tokio::time::Instant::now() + SILENCE_VIRTUAL_SINK_STARVATION,
        local_rng: OsRng,
        session_err: None,
    };

    let mut mpris_watcher = if share_now_playing {
        MprisWatcher::start().await
    } else {
        MprisWatcher::inactive()
    };
    let mut mpris_active = mpris_watcher.is_active();
    let mut last_sent_meta: Option<NowPlayingMetadata> = None;
    let mut last_sent_artwork: Option<Vec<u8>> = None;

    while !stop.is_stopped() && !client.protocol().is_closed() {
        while let Ok(cmd) = ctrl_rx.try_recv() {
            handle_audio_only_control_command(
                cmd,
                &mut pump,
                &mut client,
                &mut mpris_watcher,
                &mut mpris_active,
                &mut last_sent_meta,
                &mut last_sent_artwork,
                &stop,
                &shared,
                session_id,
                &event_tx,
            )
            .await;
            if stop.is_stopped() || client.protocol().is_closed() {
                break;
            }
        }
        if stop.is_stopped() || client.protocol().is_closed() {
            break;
        }

        if mpris_active {
            while let Some(update) = mpris_watcher.try_recv() {
                apply_mpris_now_playing_update(
                    update,
                    &mut client,
                    &mut pump,
                    &mut last_sent_meta,
                    &mut last_sent_artwork,
                    &shared,
                    session_id,
                    &stop,
                    &event_tx,
                )
                .await;
                if stop.is_stopped() || client.protocol().is_closed() {
                    break;
                }
            }
            if stop.is_stopped() || client.protocol().is_closed() {
                break;
            }
        }

        pump.pump_once(
            &mut client,
            None,
            Some(&pw_audio),
            false,
            &shared,
            session_id,
            &stop,
        )
        .await;
        if stop.is_stopped() || client.protocol().is_closed() {
            break;
        }

        let deadline = if pw_audio.uses_silence_pacing() {
            pump.next_sync_at
        } else {
            pump.next_sync_at.min(pump.next_silence_at)
        };
        tokio::select! {
            biased;
            _ = stop.wait() => break,
            maybe_np = mpris_watcher.next_update(), if mpris_active => {
                match maybe_np {
                    Some(update) => {
                        apply_mpris_now_playing_update(
                            update,
                            &mut client,
                            &mut pump,
                            &mut last_sent_meta,
                            &mut last_sent_artwork,
                            &shared,
                            session_id,
                            &stop,
                            &event_tx,
                        )
                        .await;
                    }
                    None => {
                        mpris_active = false;
                    }
                }
            }
            Some(cmd) = ctrl_rx.recv() => {
                handle_audio_only_control_command(
                    cmd,
                    &mut pump,
                    &mut client,
                    &mut mpris_watcher,
                    &mut mpris_active,
                    &mut last_sent_meta,
                    &mut last_sent_artwork,
                    &stop,
                    &shared,
                    session_id,
                    &event_tx,
                )
                .await;
            }
            res = client.step_with_notifiers(
                &pump.audio_notify,
                &pump.video_notify,
                Some(deadline),
            ) => {
                pump.handle_step_result(res, &shared, session_id, &stop);
            }
        }
    }

    mpris_watcher.stop();

    update_phase(&shared, session_id, &event_tx, SessionPhase::Stopping, None);
    let teardown_budget = if stop.is_same_device_handoff() {
        HANDOFF_TEARDOWN_TIMEOUT
    } else {
        NORMAL_TEARDOWN_TIMEOUT
    };
    let td_deadline = tokio::time::Instant::now() + teardown_budget;
    if matches!(
        tokio::time::timeout_at(td_deadline, client.request_teardown()).await,
        Ok(Ok(_))
    ) {
        while !client.protocol().is_closed() && tokio::time::Instant::now() < td_deadline {
            match tokio::time::timeout_at(td_deadline, client.step()).await {
                Ok(Ok(evs)) => {
                    if evs.iter().any(|e| matches!(e, SessionEvent::Torndown)) {
                        break;
                    }
                }
                _ => break,
            }
        }
    }
    shared.record_teardown_endpoint((device.ip, device.port));

    let _ = tokio::task::spawn_blocking(move || {
        pw_audio.stop();
    })
    .await;

    let final_phase = match &pump.session_err {
        Some(err) => SessionPhase::Error(err.clone()),
        None => SessionPhase::Idle,
    };
    update_phase(&shared, session_id, &event_tx, final_phase, None);
    emit_session_event(&shared, session_id, &event_tx, EngineEvent::Stopped);
}

#[allow(clippy::too_many_arguments)]
async fn handle_audio_only_control_command(
    cmd: LiveControlCommand,
    pump: &mut StreamPumpCtx,
    client: &mut TokioAirPlay2Client<AirPlay2Session, OsRng>,
    mpris_watcher: &mut MprisWatcher,
    mpris_active: &mut bool,
    last_sent_meta: &mut Option<NowPlayingMetadata>,
    last_sent_artwork: &mut Option<Vec<u8>>,
    stop: &SessionStop,
    shared: &SharedEngineState,
    session_id: u64,
    event_tx: &mpsc::UnboundedSender<EngineEvent>,
) {
    match cmd {
        LiveControlCommand::VolumeLinear(linear) => {
            let now_ns = client.now_ns();
            if let Err(e) = client.protocol_mut().set_volume_linear(now_ns, linear) {
                eprintln!("[ThrowBeam][gui] audio-only volume update ignored: {e}");
                return;
            }
            if let Ok(events) = client.flush_outputs_realtime().await {
                if !events.is_empty() {
                    pump.handle_events(events, shared, session_id, stop);
                }
            }
        }
        LiveControlCommand::QualityPreset(preset) => {
            if shared.current_session_id.load(Ordering::Acquire) == session_id {
                let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                if shared.current_session_id.load(Ordering::Acquire) == session_id {
                    meta.quality_preset = preset;
                    shared.meta_generation.fetch_add(1, Ordering::Release);
                }
            }
        }
        LiveControlCommand::ShareNowPlaying(enabled) => {
            if enabled {
                if !*mpris_active {
                    let started = MprisWatcher::start().await;
                    *mpris_active = started.is_active();
                    let prev = std::mem::replace(mpris_watcher, started);
                    prev.stop();
                }
            } else {
                let prev = std::mem::replace(mpris_watcher, MprisWatcher::inactive());
                prev.stop();
                *mpris_active = false;
                *last_sent_meta = None;
                *last_sent_artwork = None;
                if shared.current_session_id.load(Ordering::Acquire) == session_id {
                    let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                    if shared.current_session_id.load(Ordering::Acquire) == session_id
                        && meta.now_playing_line.take().is_some()
                    {
                        shared.meta_generation.fetch_add(1, Ordering::Release);
                    }
                }
                emit_session_event(shared, session_id, event_tx, EngineEvent::StatusChanged);
            }
        }
        LiveControlCommand::CaptureMode { .. }
        | LiveControlCommand::StopMirrorOnLock(_)
        | LiveControlCommand::InhibitSleep(_) => {
            // Video <-> AudioOnly mode transitions require a full RTSP session restart;
            // lock-screen stop and video sleep inhibition apply exclusively to video casting.
        }
    }
}

/// Handles upstream portal stream termination:
/// - Guards against stale `Notify` permits by verifying `pipeline.is_video_source_ended()` on the
///   currently active `PipeWireVideoCapture`.
/// - In `SingleWindow` mode (user closed the shared window): gracefully transitions straight back
///   to full-screen `Mirror Display` (`PrimaryMonitor`) using the saved monitor restore token while
///   keeping RTSP, PTP, and audio uninterrupted.
/// - In `PrimaryMonitor` / `Virtual1080p60` (or if fallback is cancelled/fails): triggers
///   cooperative Dual `TEARDOWN` once without ever looping infinitely.
#[allow(clippy::too_many_arguments)]
async fn handle_video_source_ended(
    pipeline: &mut LinuxCastPipeline,
    active_capture_mode: &mut CaptureModeChoice,
    pump: &mut StreamPumpCtx,
    client: &mut TokioAirPlay2Client<AirPlay2Session, OsRng>,
    stop: &SessionStop,
    shared: &SharedEngineState,
    session_id: u64,
    event_tx: &mpsc::UnboundedSender<EngineEvent>,
) {
    if !pipeline.is_video_source_ended() {
        return;
    }

    if *active_capture_mode == CaptureModeChoice::SingleWindow {
        let swap_opt = switch_pipeline_capture_mode(
            pipeline,
            CaptureModeChoice::PrimaryMonitor.to_capture_target_mode(),
            true,
            false,
            pump,
            client,
            shared,
            session_id,
            stop,
        )
        .await;

        match swap_opt {
            None => return,
            Some(Ok(())) => {
                pipeline.request_keyframe();
                pump.awaiting_idr = true;
                *active_capture_mode = CaptureModeChoice::PrimaryMonitor;
                if shared.current_session_id.load(Ordering::Acquire) == session_id {
                    let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                    if shared.current_session_id.load(Ordering::Acquire) == session_id {
                        meta.active_mode = CaptureModeChoice::PrimaryMonitor;
                        meta.backend = pipeline.active_backend();
                        meta.encoder_label = pipeline.encoder_label().to_string();
                        shared.meta_generation.fetch_add(1, Ordering::Release);
                    }
                }
                emit_session_event(
                    shared,
                    session_id,
                    event_tx,
                    EngineEvent::CaptureModeChanged(CaptureModeChoice::PrimaryMonitor),
                );
                emit_session_event(shared, session_id, event_tx, EngineEvent::StatusChanged);
                return;
            }
            Some(Err(e)) => {
                eprintln!(
                    "[ThrowBeam][gui] window closed and automatic fallback to Mirror Display ended: {e}"
                );
            }
        }
    }

    stop.trigger();
}

#[allow(clippy::too_many_arguments)]
async fn handle_live_control_command(
    cmd: LiveControlCommand,
    pipeline: &mut LinuxCastPipeline,
    active_capture_mode: &mut CaptureModeChoice,
    pump: &mut StreamPumpCtx,
    client: &mut TokioAirPlay2Client<AirPlay2Session, OsRng>,
    inhibit_guard: &mut SessionInhibitGuard,
    lock_monitor: &mut ScreenLockMonitor,
    lock_monitor_active: &mut bool,
    stop: &SessionStop,
    shared: &SharedEngineState,
    session_id: u64,
    event_tx: &mpsc::UnboundedSender<EngineEvent>,
) {
    match cmd {
        LiveControlCommand::CaptureMode {
            mode,
            use_restore_token,
        } => {
            if mode.is_audio_only() {
                // Video -> AudioOnly requires a fresh RTSP session without streamType=110.
                return;
            }
            if mode == *active_capture_mode
                && use_restore_token
                && !pipeline.is_video_source_ended()
            {
                return;
            }
            let forward_old_video = !pipeline.is_video_source_ended();
            let swap_opt = switch_pipeline_capture_mode(
                pipeline,
                mode.to_capture_target_mode(),
                use_restore_token,
                forward_old_video,
                pump,
                client,
                shared,
                session_id,
                stop,
            )
            .await;

            match swap_opt {
                None => {}
                Some(Ok(())) => {
                    pipeline.request_keyframe();
                    *active_capture_mode = mode;
                    if shared.current_session_id.load(Ordering::Acquire) == session_id {
                        let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                        if shared.current_session_id.load(Ordering::Acquire) == session_id {
                            meta.active_mode = mode;
                            meta.backend = pipeline.active_backend();
                            meta.encoder_label = pipeline.encoder_label().to_string();
                            shared.meta_generation.fetch_add(1, Ordering::Release);
                        }
                    }
                    emit_session_event(
                        shared,
                        session_id,
                        event_tx,
                        EngineEvent::CaptureModeChanged(mode),
                    );
                    emit_session_event(shared, session_id, event_tx, EngineEvent::StatusChanged);
                }
                Some(Err(e)) => {
                    eprintln!("[ThrowBeam][gui] live capture-mode switch cancelled/failed: {e}");
                    emit_session_event(
                        shared,
                        session_id,
                        event_tx,
                        EngineEvent::CaptureModeReverted(*active_capture_mode),
                    );
                }
            }
        }
        LiveControlCommand::QualityPreset(preset) => {
            if let Some(new_bitrate_bps) = pipeline.set_quality_preset(preset) {
                pipeline.update_bitrate(new_bitrate_bps);
            }
            let mut state = pipeline.abr_state();
            let applied = pipeline.current_bitrate_bps();
            if applied != 0 {
                state.current_bitrate_bps = applied;
            }
            if shared.current_session_id.load(Ordering::Acquire) == session_id {
                shared.record_abr_state(&state);
                let mut meta = shared.meta.lock().unwrap_or_else(|e| e.into_inner());
                if shared.current_session_id.load(Ordering::Acquire) == session_id {
                    meta.quality_preset = preset;
                    shared.meta_generation.fetch_add(1, Ordering::Release);
                }
            }
            emit_session_event(shared, session_id, event_tx, EngineEvent::StatusChanged);
        }
        LiveControlCommand::VolumeLinear(linear) => {
            let now_ns = client.now_ns();
            if client
                .protocol_mut()
                .set_volume_linear(now_ns, linear)
                .is_ok()
            {
                if let Ok(events) = client.flush_outputs_realtime().await {
                    if !events.is_empty() {
                        pump.handle_events(events, shared, session_id, stop);
                    }
                }
            }
        }
        LiveControlCommand::InhibitSleep(enabled) => {
            if enabled {
                if !inhibit_guard.is_active() {
                    let next =
                        SessionInhibitGuard::acquire_best_effort(None, DEFAULT_INHIBIT_REASON)
                            .await;
                    let prev = std::mem::replace(inhibit_guard, next);
                    prev.release().await;
                }
            } else if inhibit_guard.is_active() {
                let prev = std::mem::replace(inhibit_guard, SessionInhibitGuard::inactive());
                prev.release().await;
            }
        }
        LiveControlCommand::StopMirrorOnLock(enabled) => {
            if enabled {
                if !*lock_monitor_active {
                    let next = ScreenLockMonitor::start(None).await;
                    *lock_monitor_active = next.is_active();
                    let prev = std::mem::replace(lock_monitor, next);
                    prev.stop().await;
                }
            } else {
                let prev = std::mem::replace(lock_monitor, ScreenLockMonitor::inactive());
                prev.stop().await;
                *lock_monitor_active = false;
            }
        }
        LiveControlCommand::ShareNowPlaying(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_session_stop_race_free_before_and_after_wait() {
        // 1. Trigger BEFORE wait() -> resolves immediately without hanging
        let stop_pre = SessionStop::new();
        stop_pre.trigger();
        tokio::time::timeout(Duration::from_millis(50), stop_pre.wait())
            .await
            .expect("stop.wait() should resolve immediately when already triggered");

        // 2. Trigger AFTER multiple waiters suspend -> wakes all waiters
        let stop_live = SessionStop::new();
        let s1 = Arc::clone(&stop_live);
        let s2 = Arc::clone(&stop_live);
        let w1 = tokio::spawn(async move { s1.wait().await });
        let w2 = tokio::spawn(async move { s2.wait().await });
        tokio::task::yield_now().await;
        stop_live.trigger();
        tokio::time::timeout(Duration::from_millis(100), async {
            let _ = tokio::join!(w1, w2);
        })
        .await
        .expect("all concurrent stop.wait() tasks must wake promptly");
    }

    #[tokio::test]
    async fn test_wait_for_source_ended_catches_missed_notify_waiters_edge() {
        let notify = Arc::new(Notify::new());
        let ended = Arc::new(AtomicBool::new(false));

        // Simulate pw_video firing notify_waiters() while run_cast_session was busy in flush_outputs()
        // BEFORE wait_for_source_ended() was even constructed!
        ended.store(true, Ordering::Release);
        notify.notify_waiters();

        tokio::time::timeout(
            Duration::from_millis(25),
            wait_for_source_ended(&notify, || ended.load(Ordering::Acquire)),
        )
        .await
        .expect("wait_for_source_ended must never sleep past an already-set source_ended flag");

        // Now test async wakeup when pw_video signals after wait_for_source_ended is parked
        let notify2 = Arc::new(Notify::new());
        let ended2 = Arc::new(AtomicBool::new(false));
        let n_bg = Arc::clone(&notify2);
        let e_bg = Arc::clone(&ended2);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            e_bg.store(true, Ordering::Release);
            n_bg.notify_waiters();
        });

        tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_source_ended(&notify2, || ended2.load(Ordering::Acquire)),
        )
        .await
        .expect("wait_for_source_ended must wake immediately on notify_waiters()");
    }

    #[test]
    fn test_is_user_portal_cancel_distinguishes_cancel_from_real_errors() {
        let user_cancel = CoreError::Capture(
            "ScreenCast Start failed or cancelled: Portal request was cancelled".to_string(),
        );
        assert!(is_user_portal_cancel(&user_cancel));

        let dbus_err = CoreError::Capture(
            "failed to connect to org.freedesktop.portal.ScreenCast over D-Bus".to_string(),
        );
        assert!(!is_user_portal_cancel(&dbus_err));

        let pw_timeout = CoreError::Capture(
            "ScreenCast Start failed or cancelled: timed out waiting for PipeWire".to_string(),
        );
        assert!(!is_user_portal_cancel(&pw_timeout));
    }

    #[test]
    fn test_stale_session_cannot_clobber_newer_session_meta() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let shared = SharedEngineState {
            current_session_id: AtomicU64::new(2),
            meta_generation: AtomicU64::new(1),
            active_sink_node_id: AtomicU32::new(NO_SINK_NODE_ID),
            abr_current_bitrate_bps: AtomicU32::new(0),
            abr_target_bitrate_bps: AtomicU32::new(0),
            abr_congestion_level: AtomicU8::new(CongestionLevel::None.as_u8()),
            abr_adjustments_count: AtomicU64::new(0),
            meta: Mutex::new(SessionMeta {
                phase: SessionPhase::Streaming,
                active_device_id: Some("AA:BB:CC:DD:EE:02".to_string()),
                target_name: "Bedroom".to_string(),
                active_mode: CaptureModeChoice::Virtual1080p60,
                ..Default::default()
            }),
            telemetry: Mutex::new(None),
            ptp_fallback_devices: Mutex::new(HashSet::new()),
            active_endpoint: Mutex::new(None),
            last_teardown_endpoint: Mutex::new(None),
        };

        // Stale session #1 finishes late and attempts to set Idle + emit Stopped
        update_phase(&shared, 1, &tx, SessionPhase::Idle, None);
        emit_session_event(&shared, 1, &tx, EngineEvent::Stopped);

        let meta = shared
            .meta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(meta.phase, SessionPhase::Streaming);
        assert_eq!(meta.target_name, "Bedroom");
        assert_eq!(meta.active_device_id.as_deref(), Some("AA:BB:CC:DD:EE:02"));
        assert_eq!(shared.meta_generation.load(Ordering::Acquire), 1);
        assert!(rx.try_recv().is_err(), "stale session must not emit events");

        // Active session #2 updates cleanly and advances meta_generation
        update_phase(&shared, 2, &tx, SessionPhase::Stopping, None);
        let meta2 = shared
            .meta
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        assert_eq!(meta2.phase, SessionPhase::Stopping);
        assert_eq!(shared.meta_generation.load(Ordering::Acquire), 2);
        assert!(matches!(rx.try_recv(), Ok(EngineEvent::StatusChanged)));
    }

    #[test]
    fn test_refresh_snapshot_reuses_meta_allocations_when_generation_unchanged() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let ctrl = CastEngineController::new(tx.clone());
        ctrl.shared.current_session_id.store(1, Ordering::Release);

        let mut snap = ctrl.snapshot();
        assert_eq!(snap.meta_generation, 1);
        assert_eq!(snap.phase, SessionPhase::Idle);

        let target_ptr_before = snap.target_name.as_ptr();
        let encoder_ptr_before = snap.encoder_label.as_ptr();

        // Steady-state 4 Hz ticks with unchanged `meta_generation` do not reallocate Strings
        ctrl.refresh_snapshot(&mut snap);
        assert_eq!(snap.meta_generation, 1);
        assert_eq!(snap.target_name.as_ptr(), target_ptr_before);
        assert_eq!(snap.encoder_label.as_ptr(), encoder_ptr_before);

        // Mutating phase bumps `meta_generation` and updates `snap` on the next refresh
        update_phase(
            &ctrl.shared,
            1,
            &tx,
            SessionPhase::Connecting,
            Some("Living Room".to_string()),
        );
        ctrl.refresh_snapshot(&mut snap);
        assert_eq!(snap.meta_generation, 2);
        assert_eq!(snap.phase, SessionPhase::Connecting);
        assert_eq!(snap.target_name, "Living Room");
        assert_eq!(snap.node_id, None);

        // Publishing a sink node_id while Streaming exposes `snap.node_id = Some(84)` and clears on Stopping
        update_phase(
            &ctrl.shared,
            1,
            &tx,
            SessionPhase::Streaming,
            Some("Living Room".to_string()),
        );
        sync_virtual_sink_node_id(&ctrl.shared, 1, &tx, Some(84));
        ctrl.refresh_snapshot(&mut snap);
        assert_eq!(snap.phase, SessionPhase::Streaming);
        assert_eq!(snap.node_id, Some(84));

        update_phase(&ctrl.shared, 1, &tx, SessionPhase::Stopping, None);
        ctrl.refresh_snapshot(&mut snap);
        assert_eq!(snap.phase, SessionPhase::Stopping);
        assert_eq!(snap.node_id, None);
        assert_eq!(WIFI_PROC_POLL_EVERY_TICKS, 8);
    }

    #[tokio::test]
    async fn test_stream_pump_bounds_audio_backlog_and_avoids_23ms_spurious_silence() {
        let demo = throwbeam_core::DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let dev = demo.discovered_device();
        let cfg = AirPlay2SessionConfig::new(
            dev.clone(),
            AirPlay2Auth::PairedCredential(demo.paired_credential()),
        );
        let epoch = tokio::time::Instant::now();
        let mut client = TokioAirPlay2Client::with_rng_and_epoch(
            dev.ip,
            AirPlay2Session::new(cfg),
            OsRng,
            epoch,
        );
        client
            .connect_control(dev.port)
            .await
            .expect("connect control");
        let ev = client
            .drive_until_streaming_ready()
            .await
            .expect("reach StreamingReady");
        assert!(matches!(ev, SessionEvent::StreamingReady { .. }));

        let audio_ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let audio_notify = Arc::new(Notify::new());
        let video_ring = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let video_notify = Arc::new(Notify::new());
        let telemetry = EngineTelemetry::new();

        let neg_sr = client.protocol().audio_sample_rate();
        let frame_ns = client.protocol().audio_frame_duration_ns();
        assert_eq!(neg_sr, 48_000);
        assert_eq!(frame_ns, 7_333_333);

        // Fill all 63 usable slots (~462 ms backlog at 48 kHz) to simulate a stall/portal switch burst
        for seq in 0..63u64 {
            audio_ring
                .try_push(AudioFrame {
                    sequence: seq,
                    sample_rate: neg_sr,
                    channels: 2,
                    samples_per_channel: 352,
                    pts_ns: seq * frame_ns,
                    format: AudioFormat::PcmS16Le,
                    payload: vec![0u8; throwbeam_core::RAW_PCM_FRAME_BYTES],
                })
                .expect("push audio frame");
        }
        audio_notify.notify_one();

        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let shared = SharedEngineState {
            current_session_id: AtomicU64::new(1),
            meta_generation: AtomicU64::new(1),
            active_sink_node_id: AtomicU32::new(NO_SINK_NODE_ID),
            abr_current_bitrate_bps: AtomicU32::new(0),
            abr_target_bitrate_bps: AtomicU32::new(0),
            abr_congestion_level: AtomicU8::new(CongestionLevel::None.as_u8()),
            abr_adjustments_count: AtomicU64::new(0),
            meta: Mutex::new(SessionMeta::default()),
            telemetry: Mutex::new(None),
            ptp_fallback_devices: Mutex::new(HashSet::new()),
            active_endpoint: Mutex::new(None),
            last_teardown_endpoint: Mutex::new(None),
        };
        let stop = SessionStop::new();
        let mut pump = StreamPumpCtx {
            audio_ring: Arc::clone(&audio_ring),
            audio_notify: Arc::clone(&audio_notify),
            audio_batch: Vec::with_capacity(MAX_AUDIO_DRAIN_PER_BATCH),
            video_ring,
            video_notify,
            keyframe_requested: Arc::new(AtomicBool::new(false)),
            latest_avcc: Arc::new(Mutex::new(None)),
            avcc_generation: Arc::new(AtomicU64::new(0)),
            awaiting_idr: true,
            telemetry,
            abr: None,
            last_sent_avcc: None,
            seen_avcc_gen: 0,
            last_synced_timing: (
                client.protocol().timing_mode(),
                client.protocol().active_timing_protocol(),
                client.protocol().timing_fallback_reason(),
                client.protocol().clock_id(),
            ),
            last_synced_sink_node_id: None,
            event_tx: ev_tx,
            wifi_tick_counter: 0,
            next_sync_at: tokio::time::Instant::now() + Duration::from_secs(10),
            next_silence_at: tokio::time::Instant::now() + SILENCE_LINKED_STARVATION,
            local_rng: OsRng,
            session_err: None,
        };

        // First pump trims stale 63-frame backlog down to LIVE_AUDIO_TRIM_KEEP_FRAMES (4)
        pump.pump_once(&mut client, None, None, false, &shared, 1, &stop)
            .await;
        assert!(
            !stop.is_stopped(),
            "unexpected pump error: {:?}",
            pump.session_err
        );
        assert!(audio_ring.is_empty());
        assert_eq!(
            client.protocol().audio_stats().packets_sent,
            LIVE_AUDIO_TRIM_KEEP_FRAMES as u64,
            "excess stale audio ring backlog must be trimmed instead of locking in 500 ms lag"
        );

        // Wait 90 ms (> 4096/48000 = 85.33 ms relaxed Chromium/EasyEffects quantum) with empty
        // audio_ring while virtual sink is active: must NOT inject spurious SILENCE_PCM_FRAME packets!
        tokio::time::sleep(Duration::from_millis(90)).await;
        pump.pump_once(&mut client, None, None, false, &shared, 1, &stop)
            .await;
        assert_eq!(
            client.protocol().audio_stats().packets_sent,
            LIVE_AUDIO_TRIM_KEEP_FRAMES as u64,
            "90 ms PipeWire quantum relaxation must never inject competing silence packets"
        );

        // Next, verify a 22-frame (~175.6 ms <= MAX_LIVE_AUDIO_RING_FRAMES = 24) post-VideoTcp-stall
        // batch drains completely in ONE pass (`MAX_AUDIO_DRAIN_PER_BATCH = 32`) with ZERO trim drops!
        for seq in 63..85u64 {
            audio_ring
                .try_push(AudioFrame {
                    sequence: seq,
                    sample_rate: neg_sr,
                    channels: 2,
                    samples_per_channel: 352,
                    pts_ns: seq * frame_ns,
                    format: AudioFormat::PcmS16Le,
                    payload: vec![0u8; throwbeam_core::RAW_PCM_FRAME_BYTES],
                })
                .expect("push 22-frame batch");
        }
        pump.pump_once(&mut client, None, None, false, &shared, 1, &stop)
            .await;
        assert!(
            !stop.is_stopped(),
            "unexpected pump error: {:?}",
            pump.session_err
        );
        assert!(audio_ring.is_empty());
        assert_eq!(
            client.protocol().audio_stats().packets_sent,
            (LIVE_AUDIO_TRIM_KEEP_FRAMES + 22) as u64,
            "22-frame batch must drain in one pass with zero spurious trim_oldest_keeping drops"
        );

        // Next, simulate a severe > 200 ms stall where 30 frames (> MAX_LIVE_AUDIO_RING_FRAMES = 24)
        // pile up: `trim_oldest_keeping(8)` drops 22 frames and drains the remaining 8 cleanly!
        for seq in 85..115u64 {
            audio_ring
                .try_push(AudioFrame {
                    sequence: seq,
                    sample_rate: neg_sr,
                    channels: 2,
                    samples_per_channel: 352,
                    pts_ns: seq * frame_ns,
                    format: AudioFormat::PcmS16Le,
                    payload: vec![0u8; throwbeam_core::RAW_PCM_FRAME_BYTES],
                })
                .expect("push post-stall audio frame");
        }
        pump.pump_once(&mut client, None, None, false, &shared, 1, &stop)
            .await;
        assert!(
            !stop.is_stopped(),
            "unexpected pump error: {:?}",
            pump.session_err
        );
        assert_eq!(
            client.protocol().audio_stats().packets_sent,
            (LIVE_AUDIO_TRIM_KEEP_FRAMES * 2 + 22) as u64
        );

        demo.shutdown().await;
    }

    #[tokio::test]
    async fn test_stream_pump_gates_orphaned_p_frames_and_requests_idr_when_pipeline_none() {
        let demo = throwbeam_core::DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let dev = demo.discovered_device();
        let mut cfg = AirPlay2SessionConfig::new(
            dev.clone(),
            AirPlay2Auth::PairedCredential(demo.paired_credential()),
        );
        // Cached cipher skips probe so the very first EnqueueVideoFrame requires an IDR keyframe!
        cfg.preferred_video_cipher = Some(throwbeam_core::MirrorCipherMode::HapDataStreamChaCha);
        let epoch = tokio::time::Instant::now();
        let mut client = TokioAirPlay2Client::with_rng_and_epoch(
            dev.ip,
            AirPlay2Session::new(cfg),
            OsRng,
            epoch,
        );
        client
            .connect_control(dev.port)
            .await
            .expect("connect control");
        let ev = client
            .drive_until_streaming_ready()
            .await
            .expect("reach StreamingReady");
        assert!(matches!(ev, SessionEvent::StreamingReady { .. }));

        let audio_ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let audio_notify = Arc::new(Notify::new());
        let video_ring = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let video_notify = Arc::new(Notify::new());
        let keyframe_requested = Arc::new(AtomicBool::new(false));
        let sample_avcc = vec![
            0x01, 0x64, 0x00, 0x2A, 0xFF, 0xE1, 0x00, 0x04, 0x67, 0x64, 0x00, 0x2A, 0x01, 0x00,
            0x04, 0x68, 0xEB, 0xE3, 0xCB,
        ];
        let latest_avcc = Arc::new(Mutex::new(Some(sample_avcc)));
        let avcc_generation = Arc::new(AtomicU64::new(1));
        let telemetry = EngineTelemetry::new();

        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let shared = SharedEngineState {
            current_session_id: AtomicU64::new(1),
            meta_generation: AtomicU64::new(1),
            active_sink_node_id: AtomicU32::new(NO_SINK_NODE_ID),
            abr_current_bitrate_bps: AtomicU32::new(0),
            abr_target_bitrate_bps: AtomicU32::new(0),
            abr_congestion_level: AtomicU8::new(CongestionLevel::None.as_u8()),
            abr_adjustments_count: AtomicU64::new(0),
            meta: Mutex::new(SessionMeta::default()),
            telemetry: Mutex::new(None),
            ptp_fallback_devices: Mutex::new(HashSet::new()),
            active_endpoint: Mutex::new(None),
            last_teardown_endpoint: Mutex::new(None),
        };
        let stop = SessionStop::new();
        let mut pump = StreamPumpCtx {
            audio_ring,
            audio_notify,
            audio_batch: Vec::with_capacity(MAX_AUDIO_DRAIN_PER_BATCH),
            video_ring: Arc::clone(&video_ring),
            video_notify,
            keyframe_requested: Arc::clone(&keyframe_requested),
            latest_avcc,
            avcc_generation,
            awaiting_idr: true,
            telemetry,
            abr: None,
            last_sent_avcc: None,
            seen_avcc_gen: 0,
            last_synced_timing: (
                client.protocol().timing_mode(),
                client.protocol().active_timing_protocol(),
                client.protocol().timing_fallback_reason(),
                client.protocol().clock_id(),
            ),
            last_synced_sink_node_id: None,
            event_tx: ev_tx,
            wifi_tick_counter: 0,
            next_sync_at: tokio::time::Instant::now() + Duration::from_secs(10),
            next_silence_at: tokio::time::Instant::now() + SILENCE_LINKED_STARVATION,
            local_rng: OsRng,
            session_err: None,
        };

        let dummy_idr = [0x00, 0x00, 0x00, 0x05, 0x65, 0x88, 0x84, 0x00, 0x10];
        let dummy_p = [0x00, 0x00, 0x00, 0x05, 0x41, 0x9A, 0x24, 0x6C, 0x00];

        // 1. Orphaned in-flight P-frame pushed right after `reset_for_streaming_start()`:
        //    must be silently discarded (NOT aborting the session with "initial streamType=110
        //    video frame must be an IDR keyframe"!) and must re-assert `keyframe_requested = true`.
        video_ring
            .push_encoded_slice(
                1,
                1920,
                1080,
                16_666_667,
                false,
                throwbeam_core::PixelFormat::H264Avcc,
                &dummy_p,
            )
            .expect("push orphaned P-frame");
        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert!(
            !stop.is_stopped(),
            "orphaned P-frame must be discarded instead of triggering framing error: {:?}",
            pump.session_err
        );
        assert_eq!(client.protocol().video_stats().frames_sent, 0);
        assert!(
            keyframe_requested.load(Ordering::Acquire),
            "discarding orphaned P-frame must re-assert keyframe_requested"
        );

        // 2. Push IDR + subsequent valid P-frame -> sends CodecData (even with `pipeline = None`),
        //    clears `awaiting_idr`, and transmits both frames cleanly!
        keyframe_requested.store(false, Ordering::Release);
        video_ring
            .push_encoded_slice(
                2,
                1920,
                1080,
                33_333_334,
                true,
                throwbeam_core::PixelFormat::H264Avcc,
                &dummy_idr,
            )
            .expect("push IDR");
        video_ring
            .push_encoded_slice(
                3,
                1920,
                1080,
                50_000_001,
                false,
                throwbeam_core::PixelFormat::H264Avcc,
                &dummy_p,
            )
            .expect("push valid P-frame");
        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert!(
            !stop.is_stopped(),
            "unexpected pump error: {:?}",
            pump.session_err
        );
        assert!(!pump.awaiting_idr);
        assert!(
            pump.last_sent_avcc.is_some(),
            "avcC CodecData must be sent even when pipeline is None"
        );
        assert_eq!(client.protocol().video_stats().frames_sent, 2);
        assert_eq!(client.protocol().video_stats().keyframes_sent, 1);

        // 3. Simulate a > 12 P-frame backlog during `switch_pipeline_capture_mode` (`pipeline = None`):
        //    `trim_for_low_latency(4, 12)` hard-drops all 14 P-frames and MUST set both
        //    `keyframe_requested = true` and `awaiting_idr = true`!
        for seq in 4..18u64 {
            video_ring
                .push_encoded_slice(
                    seq,
                    1920,
                    1080,
                    seq * 16_666_667,
                    false,
                    throwbeam_core::PixelFormat::H264Avcc,
                    &dummy_p,
                )
                .expect("push backlog P-frame");
        }
        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert!(
            keyframe_requested.load(Ordering::Acquire),
            "hard-drop trim during portal hot-swap (pipeline = None) must still request IDR"
        );
        assert!(pump.awaiting_idr);
        assert_eq!(client.protocol().video_stats().frames_sent, 2);

        // An in-flight P-frame arriving before encoder sees `keyframe_requested` is also gated,
        // whereas the next IDR resumes delivery cleanly!
        video_ring
            .push_encoded_slice(
                18,
                1920,
                1080,
                18 * 16_666_667,
                false,
                throwbeam_core::PixelFormat::H264Avcc,
                &dummy_p,
            )
            .expect("push post-drop orphaned P-frame");
        video_ring
            .push_encoded_slice(
                19,
                1920,
                1080,
                19 * 16_666_667,
                true,
                throwbeam_core::PixelFormat::H264Avcc,
                &dummy_idr,
            )
            .expect("push recovery IDR");
        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert!(!pump.awaiting_idr);
        assert_eq!(client.protocol().video_stats().frames_sent, 3);
        assert_eq!(client.protocol().video_stats().keyframes_sent, 2);

        demo.shutdown().await;
    }

    #[test]
    fn test_sync_virtual_sink_node_id_gates_on_streaming_phase_and_refreshes_snapshot() {
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let ctrl = CastEngineController::new(ev_tx);
        ctrl.shared.current_session_id.store(7, Ordering::Release);

        // 1. Before Streaming (e.g. Connecting), sync_virtual_sink_node_id keeps node_id = None
        update_phase(
            &ctrl.shared,
            7,
            &ctrl.event_tx,
            SessionPhase::Connecting,
            Some("Living Room".to_string()),
        );
        while ev_rx.try_recv().is_ok() {}
        sync_virtual_sink_node_id(&ctrl.shared, 7, &ctrl.event_tx, Some(84));
        assert_eq!(ctrl.snapshot().node_id, None);
        assert!(ev_rx.try_recv().is_err());

        // 2. Once Streaming, publishing node_id = Some(84) emits StatusChanged and updates snapshot
        update_phase(
            &ctrl.shared,
            7,
            &ctrl.event_tx,
            SessionPhase::Streaming,
            Some("Living Room".to_string()),
        );
        while ev_rx.try_recv().is_ok() {}
        sync_virtual_sink_node_id(&ctrl.shared, 7, &ctrl.event_tx, Some(84));
        assert!(matches!(ev_rx.try_recv(), Ok(EngineEvent::StatusChanged)));
        assert_eq!(ctrl.snapshot().node_id, Some(84));

        // 3. Reconfiguration (e.g. 48 kHz -> 44.1 kHz) updates node_id in place
        sync_virtual_sink_node_id(&ctrl.shared, 7, &ctrl.event_tx, Some(91));
        assert!(matches!(ev_rx.try_recv(), Ok(EngineEvent::StatusChanged)));
        assert_eq!(ctrl.snapshot().node_id, Some(91));

        // 4. Leaving Streaming (Stopping / Idle) immediately clears node_id back to None
        update_phase(
            &ctrl.shared,
            7,
            &ctrl.event_tx,
            SessionPhase::Stopping,
            None,
        );
        assert_eq!(ctrl.snapshot().node_id, None);
    }

    #[tokio::test]
    async fn test_stream_pump_dynamic_resolution_changes_gate_avcc_on_idr_and_update_dimensions() {
        let demo = throwbeam_core::DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let dev = demo.discovered_device();
        let mut cfg = AirPlay2SessionConfig::new(
            dev.clone(),
            AirPlay2Auth::PairedCredential(demo.paired_credential()),
        );
        cfg.preferred_video_cipher = Some(throwbeam_core::MirrorCipherMode::HapDataStreamChaCha);
        cfg.source_width = 1920;
        cfg.source_height = 1080;
        let epoch = tokio::time::Instant::now();
        let mut client = TokioAirPlay2Client::with_rng_and_epoch(
            dev.ip,
            AirPlay2Session::new(cfg),
            OsRng,
            epoch,
        );
        client
            .connect_control(dev.port)
            .await
            .expect("connect control");
        let ev = client
            .drive_until_streaming_ready()
            .await
            .expect("reach StreamingReady");
        assert!(matches!(ev, SessionEvent::StreamingReady { .. }));

        let audio_ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let audio_notify = Arc::new(Notify::new());
        let video_ring = Arc::new(FramePoolRingBuffer::<16>::new(8192));
        let video_notify = Arc::new(Notify::new());
        let keyframe_requested = Arc::new(AtomicBool::new(false));
        let synth_1080 = throwbeam_core::build_synthetic_h264_test_frame(
            1920,
            1080,
            0,
            throwbeam_core::SyntheticPatternStyle::CompactGrayI16x16,
        );
        let synth_720 = throwbeam_core::build_synthetic_h264_test_frame(
            1280,
            720,
            1,
            throwbeam_core::SyntheticPatternStyle::CompactGrayI16x16,
        );
        let avcc_1080 = synth_1080.avcc_record();
        let avcc_720 = synth_720.avcc_record();
        let idr_1080 = synth_1080.avcc_idr_au();
        let idr_720 = synth_720.avcc_idr_au();
        let dummy_p = [0x00, 0x00, 0x00, 0x05, 0x41, 0x9A, 0x24, 0x6C, 0x00];

        let latest_avcc = Arc::new(Mutex::new(Some(avcc_1080.clone())));
        let avcc_generation = Arc::new(AtomicU64::new(1));
        let telemetry = EngineTelemetry::new();
        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let shared = SharedEngineState {
            current_session_id: AtomicU64::new(1),
            meta_generation: AtomicU64::new(1),
            active_sink_node_id: AtomicU32::new(NO_SINK_NODE_ID),
            abr_current_bitrate_bps: AtomicU32::new(0),
            abr_target_bitrate_bps: AtomicU32::new(0),
            abr_congestion_level: AtomicU8::new(CongestionLevel::None.as_u8()),
            abr_adjustments_count: AtomicU64::new(0),
            meta: Mutex::new(SessionMeta::default()),
            telemetry: Mutex::new(None),
            ptp_fallback_devices: Mutex::new(HashSet::new()),
            active_endpoint: Mutex::new(None),
            last_teardown_endpoint: Mutex::new(None),
        };
        let stop = SessionStop::new();
        let mut pump = StreamPumpCtx {
            audio_ring,
            audio_notify,
            audio_batch: Vec::with_capacity(MAX_AUDIO_DRAIN_PER_BATCH),
            video_ring: Arc::clone(&video_ring),
            video_notify,
            keyframe_requested,
            latest_avcc: Arc::clone(&latest_avcc),
            avcc_generation: Arc::clone(&avcc_generation),
            awaiting_idr: true,
            telemetry,
            abr: None,
            last_sent_avcc: None,
            seen_avcc_gen: 0,
            last_synced_timing: (
                client.protocol().timing_mode(),
                client.protocol().active_timing_protocol(),
                client.protocol().timing_fallback_reason(),
                client.protocol().clock_id(),
            ),
            last_synced_sink_node_id: None,
            event_tx: ev_tx,
            wifi_tick_counter: 0,
            next_sync_at: tokio::time::Instant::now() + Duration::from_secs(10),
            next_silence_at: tokio::time::Instant::now() + SILENCE_LINKED_STARVATION,
            local_rng: OsRng,
            session_err: None,
        };

        // 1. Initial 1080p IDR
        let t0 = client.now_ns().max(1);
        video_ring
            .push_encoded_slice(
                0,
                1920,
                1080,
                t0,
                true,
                throwbeam_core::PixelFormat::H264Avcc,
                &idr_1080,
            )
            .expect("push 1080p IDR");
        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert_eq!(pump.last_sent_avcc.as_deref(), Some(avcc_1080.as_slice()));
        assert_eq!(client.protocol().config().source_width, 1920);
        assert_eq!(client.protocol().config().source_height, 1080);

        // 2. Simulate encoder downshifting `1080p60 -> 720p60`: `latest_avcc` + `avcc_generation`
        //    are already updated to `avcc_720` BEFORE two trailing `1080p` P-frames are popped!
        video_ring
            .push_encoded_slice(
                1,
                1920,
                1080,
                t0 + 16_666_667,
                false,
                throwbeam_core::PixelFormat::H264Avcc,
                &dummy_p,
            )
            .expect("push trailing 1080p P1");
        video_ring
            .push_encoded_slice(
                2,
                1920,
                1080,
                t0 + 33_333_334,
                false,
                throwbeam_core::PixelFormat::H264Avcc,
                &dummy_p,
            )
            .expect("push trailing 1080p P2");
        *latest_avcc.lock().unwrap_or_else(|e| e.into_inner()) = Some(avcc_720.clone());
        avcc_generation.store(2, Ordering::Release);

        // Drain the two trailing 1080p P-frames first: MUST NOT emit `avcc_720` on non-IDR P-frames!
        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert!(
            !stop.is_stopped(),
            "unexpected pump error: {:?}",
            pump.session_err
        );
        assert_eq!(
            pump.last_sent_avcc.as_deref(),
            Some(avcc_1080.as_slice()),
            "720p CodecData must NEVER be emitted ahead of trailing 1080p P-frames"
        );
        assert_eq!(pump.seen_avcc_gen, 1);

        // Now push the 720p IDR (`1280x720`) near the +50 ms future window edge -> emits `avcc_720`
        // with updated `1280x720` dimensions!
        let t_720 = client.now_ns() + 40_000_000;
        video_ring
            .push_encoded_slice(
                3,
                1280,
                720,
                t_720,
                true,
                throwbeam_core::PixelFormat::H264Avcc,
                &idr_720,
            )
            .expect("push 720p IDR");
        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert_eq!(pump.last_sent_avcc.as_deref(), Some(avcc_720.as_slice()));
        assert_eq!(pump.seen_avcc_gen, 2);
        assert_eq!(client.protocol().config().source_width, 1280);
        assert_eq!(client.protocol().config().source_height, 720);

        // 3. Upshift back `720p60 -> 1080p60` with a trailing `720p` P-frame ahead of the `1080p` IDR
        let t_up = client.now_ns();
        video_ring
            .push_encoded_slice(
                4,
                1280,
                720,
                t_up,
                false,
                throwbeam_core::PixelFormat::H264Avcc,
                &dummy_p,
            )
            .expect("push trailing 720p P-frame");
        video_ring
            .push_encoded_slice(
                5,
                1920,
                1080,
                t_up + 16_666_667,
                true,
                throwbeam_core::PixelFormat::H264Avcc,
                &idr_1080,
            )
            .expect("push upshifted 1080p IDR");
        *latest_avcc.lock().unwrap_or_else(|e| e.into_inner()) = Some(avcc_1080.clone());
        avcc_generation.store(3, Ordering::Release);

        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert_eq!(pump.last_sent_avcc.as_deref(), Some(avcc_1080.as_slice()));
        assert_eq!(pump.seen_avcc_gen, 3);
        assert_eq!(client.protocol().config().source_width, 1920);
        assert_eq!(client.protocol().config().source_height, 1080);

        // 4. Consecutive same-resolution 1080p IDR (`avcc_generation` unchanged at `3`) MUST ALSO
        //    emit a paired `0x01` CodecData packet (`config-interval=-1` parity)!
        let t_repeat_idr = client.now_ns() + 20_000_000;
        video_ring
            .push_encoded_slice(
                6,
                1920,
                1080,
                t_repeat_idr,
                true,
                throwbeam_core::PixelFormat::H264Avcc,
                &idr_1080,
            )
            .expect("push repeat 1080p IDR");
        pump.pump_once(&mut client, None, None, true, &shared, 1, &stop)
            .await;
        assert_eq!(pump.seen_avcc_gen, 3);

        tokio::time::sleep(Duration::from_millis(40)).await;
        let snap = demo.stats().snapshot();
        assert_eq!(
            snap.codec_data_received, 4,
            "expected exact 4 CodecData packets (initial 1080p -> 720p -> 1080p -> periodic 1080p IDR)"
        );
        assert_eq!(snap.video_frames_received, 7);
        assert_eq!(snap.video_keyframes_received, 4);

        demo.shutdown().await;
    }

    #[tokio::test]
    async fn test_stalled_ntp_handshake_triggers_ptp_fallback_once_and_recovers() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};

        let demo = throwbeam_core::DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let demo_addr = demo.control_addr();
        let mut dev = demo.discovered_device();

        // Proxy listener on 127.0.0.1:0:
        // - Connection #1 (NtpWithPtpFallback): accepts and stalls so ntp_timing_responses_sent == 0.
        // - Connection #2 (automatic PtpOnly retry): proxies cleanly to DemoLoopbackReceiver.
        let proxy_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proxy listener");
        let proxy_port = proxy_listener
            .local_addr()
            .expect("proxy local addr")
            .port();
        dev.port = proxy_port;

        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted_connections);
        let server_task = tokio::spawn(async move {
            let mut held_stalled = Vec::new();
            loop {
                let Ok((mut inbound, _)) = proxy_listener.accept().await else {
                    break;
                };
                let conn_idx = accepted_bg.fetch_add(1, Ordering::AcqRel) + 1;
                if conn_idx == 1 {
                    // Drain initial client bytes without replying so handshake stalls with 0 NTP responses.
                    let mut sink_buf = [0u8; 512];
                    let _ = tokio::time::timeout(
                        Duration::from_millis(20),
                        inbound.read(&mut sink_buf),
                    )
                    .await;
                    held_stalled.push(inbound);
                } else {
                    if let Ok(mut upstream) = TcpStream::connect(demo_addr).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                    }
                    break;
                }
            }
            drop(held_stalled);
        });

        let stop = SessionStop::new();
        let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel::<String>();
        let timeouts = HandshakeTimeouts {
            ntp_stall_fallback: Duration::from_millis(120),
            outer_connecting: Duration::from_secs(4),
            fallback_teardown: Duration::from_millis(50),
            cancel_teardown: Duration::from_millis(50),
        };

        let outcome = connect_and_drive_handshake(
            &dev,
            AirPlay2Auth::PairedCredential(demo.paired_credential()),
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::VideoAndAudio,
            1920,
            1080,
            tokio::time::Instant::now(),
            timeouts,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;

        match outcome {
            HandshakeOutcome::Ready(connected) => {
                assert!(
                    connected.fell_back_to_ptp,
                    "stalled NtpWithPtpFallback with 0 NTP responses must fall back to PtpOnly"
                );
                assert_eq!(
                    connected.client.protocol().config().timing_protocol,
                    TimingProtocolPreference::PtpOnly
                );
                assert!(matches!(
                    connected.client.protocol().timing_mode(),
                    Some(TimingMode::Ptp | TimingMode::PtpConfirmed)
                ));
                assert_eq!(accepted_connections.load(Ordering::Acquire), 2);
                drop(connected);
            }
            HandshakeOutcome::Cancelled => panic!("unexpected handshake cancellation"),
            HandshakeOutcome::IdentityMismatch(msg) => {
                panic!("unexpected identity mismatch: {msg}")
            }
            HandshakeOutcome::Error(msg) => {
                panic!("expected PTP fallback recovery, got error: {msg}")
            }
        }

        let _ = tokio::time::timeout(Duration::from_secs(1), server_task).await;
        demo.shutdown().await;
    }

    #[tokio::test]
    async fn test_stalled_ntp_fallback_does_not_loop_and_outer_timeout_terminates_cleanly() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalled tcp listener");
        let port = listener.local_addr().expect("listener addr").port();

        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted_connections);
        let server_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepted_bg.fetch_add(1, Ordering::AcqRel);
                held.push(stream);
            }
        });

        let mut dev = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            &[
                "deviceid=02:AA:BB:CC:DD:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        assert!(dev.features.supports_ptp());

        let stop = SessionStop::new();
        let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel::<String>();
        let timeouts = HandshakeTimeouts {
            ntp_stall_fallback: Duration::from_millis(80),
            outer_connecting: Duration::from_millis(240),
            fallback_teardown: Duration::from_millis(30),
            cancel_teardown: Duration::from_millis(30),
        };

        // 1. NtpWithPtpFallback stalls on attempt #1 -> falls back ONCE to PtpOnly ->
        //    second stall hits outer timeout without looping infinitely (exact 2 connections).
        let started = tokio::time::Instant::now();
        let outcome = connect_and_drive_handshake(
            &dev,
            AirPlay2Auth::TransientPin3939,
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::VideoAndAudio,
            1920,
            1080,
            tokio::time::Instant::now(),
            timeouts,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;
        let elapsed = started.elapsed();

        match outcome {
            HandshakeOutcome::Error(msg) => {
                let lower = msg.to_ascii_lowercase();
                assert!(
                    lower.contains("timed out"),
                    "expected descriptive timeout error, got: {msg}"
                );
                assert!(
                    !lower.contains("airplay"),
                    "user-facing timeout error must not contain protocol brand string: {msg}"
                );
            }
            HandshakeOutcome::Ready(_) => panic!("stalled server must not succeed"),
            HandshakeOutcome::Cancelled => panic!("unexpected cancellation"),
            HandshakeOutcome::IdentityMismatch(msg) => {
                panic!("unexpected identity mismatch: {msg}")
            }
        }
        assert_eq!(
            accepted_connections.load(Ordering::Acquire),
            2,
            "stalled NtpWithPtpFallback must fall back exactly once and never loop"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "outer timeout must terminate promptly instead of hanging (took {elapsed:?})"
        );

        // 2. Receiver without PTP support (`!supports_ptp()`) must NOT retry and must terminate
        //    cleanly at the outer timeout after exactly 1 connection.
        accepted_connections.store(0, Ordering::Release);
        dev.features =
            throwbeam_core::AirPlayFeatures(throwbeam_core::AirPlayFeatures::SCREEN_MIRRORING);
        assert!(!dev.features.supports_ptp());

        let outcome_no_ptp = connect_and_drive_handshake(
            &dev,
            AirPlay2Auth::TransientPin3939,
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::VideoAndAudio,
            1920,
            1080,
            tokio::time::Instant::now(),
            HandshakeTimeouts {
                ntp_stall_fallback: Duration::from_millis(60),
                outer_connecting: Duration::from_millis(160),
                fallback_teardown: Duration::from_millis(25),
                cancel_teardown: Duration::from_millis(25),
            },
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;
        assert!(
            matches!(outcome_no_ptp, HandshakeOutcome::Error(ref m) if m.to_ascii_lowercase().contains("timed out"))
        );
        assert_eq!(
            accepted_connections.load(Ordering::Acquire),
            1,
            "non-PTP receiver must not attempt PtpOnly reconnect"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn test_interactive_pin_wait_does_not_consume_network_handshake_timeout_budget() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Direct HandshakeBudget & fallback predicate unit assertions
        let t0 = tokio::time::Instant::now();
        let mut budget = HandshakeBudget::new(Duration::from_secs(15), Duration::from_millis(3500));
        budget.resume_network(t0);
        budget.pause_for_pin(t0 + Duration::from_millis(400));
        // Simulate 45 seconds spent waiting for the user to type the on-screen 4-digit PIN
        let t_after_pin = t0 + Duration::from_secs(45);
        assert_eq!(
            budget.total_elapsed(t_after_pin),
            Duration::from_millis(400)
        );
        assert_eq!(
            budget.attempt_elapsed(t_after_pin),
            Duration::from_millis(400)
        );
        assert_eq!(
            budget.remaining_outer(t_after_pin),
            Duration::from_millis(14_600)
        );
        assert_eq!(
            budget.remaining_ntp_fallback(t_after_pin),
            Duration::from_millis(3100)
        );
        budget.resume_network(t_after_pin);
        assert_eq!(
            budget.total_elapsed(t_after_pin + Duration::from_millis(100)),
            Duration::from_millis(500)
        );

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

        // 2. End-to-end async mock server test:
        //    POST /pair-pin-start -> 200 OK -> PinRequired -> user sleeps 320 ms (> outer 200 ms!)
        //    -> user enters PIN -> client MUST NOT have timed out during WaitingPin and MUST send
        //    POST /pair-setup M1 before network timeout resumes!
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock pin listener");
        let port = listener.local_addr().expect("mock pin addr").port();

        let saw_m1 = Arc::new(AtomicBool::new(false));
        let saw_m1_bg = Arc::clone(&saw_m1);
        let server_task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = [0u8; 1024];
            let n = stream.read(&mut req_buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            if req_text.contains("/pair-pin-start") {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
            // Wait for M1 after the user submits the PIN, then intentionally stall so outer timeout triggers
            let mut m1_buf = [0u8; 1024];
            if let Ok(Ok(len)) =
                tokio::time::timeout(Duration::from_secs(2), stream.read(&mut m1_buf)).await
            {
                if len > 0 && String::from_utf8_lossy(&m1_buf[..len]).contains("/pair-setup") {
                    saw_m1_bg.store(true, Ordering::Release);
                }
            }
            // Keep socket open while client hits its resumed outer network timeout
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let dev = DiscoveredDevice::from_txt(
            "Studio Display",
            Some("Studio-Display.local."),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            &[
                "deviceid=02:AA:BB:CC:DD:02".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );

        let stop = SessionStop::new();
        let (pin_tx, mut pin_rx) = mpsc::unbounded_channel::<String>();
        let pin_prompts = Arc::new(AtomicUsize::new(0));
        let pin_prompts_cb = Arc::clone(&pin_prompts);
        let resumed_count = Arc::new(AtomicUsize::new(0));
        let resumed_cb = Arc::clone(&resumed_count);

        let timeouts = HandshakeTimeouts {
            ntp_stall_fallback: Duration::from_millis(90),
            outer_connecting: Duration::from_millis(200),
            fallback_teardown: Duration::from_millis(30),
            cancel_teardown: Duration::from_millis(30),
        };

        let outcome = connect_and_drive_handshake(
            &dev,
            AirPlay2Auth::InteractiveOnScreenPin,
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::VideoAndAudio,
            1920,
            1080,
            tokio::time::Instant::now(),
            timeouts,
            &stop,
            &mut pin_rx,
            move || {
                pin_prompts_cb.fetch_add(1, Ordering::AcqRel);
                let tx = pin_tx.clone();
                tokio::spawn(async move {
                    // Sleep LONGER than both ntp_stall_fallback (90 ms) and outer_connecting (200 ms)
                    tokio::time::sleep(Duration::from_millis(320)).await;
                    let _ = tx.send("4821".to_string());
                });
            },
            move || {
                resumed_cb.fetch_add(1, Ordering::AcqRel);
            },
            |_| {},
            || {},
        )
        .await;

        assert_eq!(pin_prompts.load(Ordering::Acquire), 1);
        assert_eq!(resumed_count.load(Ordering::Acquire), 1);
        assert!(
            saw_m1.load(Ordering::Acquire),
            "interactive PIN wait longer than outer timeout must pause budget so M1 is sent after PIN entry"
        );
        assert!(matches!(
            outcome,
            HandshakeOutcome::Error(ref msg) if msg.to_ascii_lowercase().contains("timed out")
        ));

        server_task.abort();
    }

    #[tokio::test]
    async fn test_cancel_during_connecting_after_connect_exits_promptly() {
        use std::net::{IpAddr, Ipv4Addr};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind cancel listener");
        let port = listener.local_addr().expect("cancel addr").port();

        let stop = SessionStop::new();
        let stop_bg = Arc::clone(&stop);
        let server_task = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_millis(40)).await;
                stop_bg.trigger();
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        let dev = DiscoveredDevice::from_txt(
            "Office TV",
            Some("Office-TV.local."),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            &[
                "deviceid=02:AA:BB:CC:DD:03".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );

        let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel::<String>();
        let started = tokio::time::Instant::now();
        let outcome = connect_and_drive_handshake(
            &dev,
            AirPlay2Auth::TransientPin3939,
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::VideoAndAudio,
            1920,
            1080,
            tokio::time::Instant::now(),
            HandshakeTimeouts::DEFAULT,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;

        assert!(matches!(outcome, HandshakeOutcome::Cancelled));
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "cancellation during Connecting must abort promptly (took {:?})",
            started.elapsed()
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn test_audio_only_handshake_streams_alac_and_live_volume_without_video_setup() {
        let demo = throwbeam_core::DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let dev = demo.discovered_device();
        let stop = SessionStop::new();
        let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel::<String>();

        let outcome = connect_and_drive_handshake(
            &dev,
            AirPlay2Auth::PairedCredential(demo.paired_credential()),
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::AudioOnly,
            0,
            0,
            tokio::time::Instant::now(),
            HandshakeTimeouts::DEFAULT,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;

        let mut connected = match outcome {
            HandshakeOutcome::Ready(c) => c,
            HandshakeOutcome::Cancelled => panic!("unexpected cancellation"),
            HandshakeOutcome::IdentityMismatch(msg) => {
                panic!("unexpected identity mismatch: {msg}")
            }
            HandshakeOutcome::Error(msg) => panic!("audio-only handshake failed: {msg}"),
        };
        assert!(connected.client.protocol().is_audio_only());
        assert_eq!(connected.video_cipher, None);
        assert!(connected
            .client
            .protocol()
            .active_timing_protocol()
            .is_some());

        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let shared = SharedEngineState {
            current_session_id: AtomicU64::new(1),
            meta_generation: AtomicU64::new(1),
            active_sink_node_id: AtomicU32::new(NO_SINK_NODE_ID),
            abr_current_bitrate_bps: AtomicU32::new(0),
            abr_target_bitrate_bps: AtomicU32::new(0),
            abr_congestion_level: AtomicU8::new(CongestionLevel::None.as_u8()),
            abr_adjustments_count: AtomicU64::new(0),
            meta: Mutex::new(SessionMeta::default()),
            telemetry: Mutex::new(None),
            ptp_fallback_devices: Mutex::new(HashSet::new()),
            active_endpoint: Mutex::new(None),
            last_teardown_endpoint: Mutex::new(None),
        };
        let audio_ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let audio_notify = Arc::new(Notify::new());
        let neg_sr = connected.client.protocol().audio_sample_rate();
        let frame_ns = connected.client.protocol().audio_frame_duration_ns();
        for seq in 0..4u64 {
            audio_ring
                .try_push(AudioFrame {
                    sequence: seq,
                    sample_rate: neg_sr,
                    channels: 2,
                    samples_per_channel: 352,
                    pts_ns: seq * frame_ns,
                    format: AudioFormat::PcmS16Le,
                    payload: vec![0u8; throwbeam_core::RAW_PCM_FRAME_BYTES],
                })
                .expect("push audio-only frame");
        }
        let mut pump = StreamPumpCtx {
            audio_ring: Arc::clone(&audio_ring),
            audio_notify,
            audio_batch: Vec::with_capacity(MAX_AUDIO_DRAIN_PER_BATCH),
            video_ring: Arc::new(FramePoolRingBuffer::<16>::new(64)),
            video_notify: Arc::new(Notify::new()),
            keyframe_requested: Arc::new(AtomicBool::new(false)),
            latest_avcc: Arc::new(Mutex::new(None)),
            avcc_generation: Arc::new(AtomicU64::new(0)),
            awaiting_idr: false,
            telemetry: EngineTelemetry::new(),
            abr: None,
            last_sent_avcc: None,
            seen_avcc_gen: 0,
            last_synced_timing: (
                connected.client.protocol().timing_mode(),
                connected.client.protocol().active_timing_protocol(),
                connected.client.protocol().timing_fallback_reason(),
                connected.client.protocol().clock_id(),
            ),
            last_synced_sink_node_id: None,
            event_tx: ev_tx,
            wifi_tick_counter: 0,
            next_sync_at: tokio::time::Instant::now() + Duration::from_secs(10),
            next_silence_at: tokio::time::Instant::now() + SILENCE_LINKED_STARVATION,
            local_rng: OsRng,
            session_err: None,
        };

        pump.pump_once(&mut connected.client, None, None, false, &shared, 1, &stop)
            .await;
        assert!(!stop.is_stopped());
        assert_eq!(connected.client.protocol().audio_stats().packets_sent, 4);
        assert_eq!(connected.client.protocol().video_stats().frames_sent, 0);

        // Live volume control via encrypted RTSP SET_PARAMETER works in Audio-Only mode
        let mut mpris_watcher = MprisWatcher::inactive();
        let mut mpris_active = false;
        let mut last_sent_meta = None;
        let mut last_sent_artwork = None;
        let (ctrl_ev_tx, _ctrl_ev_rx) = mpsc::unbounded_channel();
        handle_audio_only_control_command(
            LiveControlCommand::VolumeLinear(0.5),
            &mut pump,
            &mut connected.client,
            &mut mpris_watcher,
            &mut mpris_active,
            &mut last_sent_meta,
            &mut last_sent_artwork,
            &stop,
            &shared,
            1,
            &ctrl_ev_tx,
        )
        .await;
        assert!(connected.client.protocol().volume_db() < 0.0);
        assert!(!stop.is_stopped());

        best_effort_teardown(&mut connected.client, Duration::from_millis(300)).await;
        demo.shutdown().await;
    }

    #[test]
    fn test_abr_state_updates_snapshot_lock_free_without_bumping_meta_generation() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let ctrl = CastEngineController::new(tx);
        let mut snap = ctrl.snapshot();
        assert_eq!(snap.quality_preset, StreamQualityPreset::Auto);
        assert_eq!(snap.current_bitrate_bps, 0);
        assert_eq!(snap.abr_congestion_level, CongestionLevel::None);
        assert!(!snap.audio_only);

        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
        ctrl.shared.record_abr_state(&abr.state());
        let gen_before = snap.meta_generation;
        ctrl.refresh_snapshot(&mut snap);
        assert_eq!(snap.meta_generation, gen_before);
        assert_eq!(
            snap.current_bitrate_bps,
            StreamQualityPreset::Auto.initial_bitrate_bps()
        );
        assert_eq!(snap.abr_congestion_level, CongestionLevel::None);

        // Severe queue backpressure steps bitrate down and surfaces in InspectorSnapshot
        let congested_sample = AdaptiveBitrateSample {
            transport: SinkTransportStats {
                audio_packets_sent: 200,
                audio_nacks_received: 30,
                audio_retransmits_sent: 30,
                avg_write_latency_us: 140_000,
                ..Default::default()
            },
            rtt_us: Some(150_000),
            wifi_signal_dbm: Some(-79),
            wifi_link_quality: Some(25),
            dropped_video_frames: 6,
            send_queue_depth: 14,
            send_queue_capacity: 16,
        };
        let updated = abr.observe(2_000_000_000, &congested_sample);
        assert!(updated.is_some());
        ctrl.shared.record_abr_state(&abr.state());
        ctrl.refresh_snapshot(&mut snap);
        assert_eq!(snap.meta_generation, gen_before);
        assert_eq!(snap.abr_congestion_level, CongestionLevel::Severe);
        assert!(snap.current_bitrate_bps < StreamQualityPreset::Auto.initial_bitrate_bps());
        assert_eq!(snap.abr_adjustments_count, 1);

        // Switching preset clamps cleanly to 720p60 bounds
        let switched = abr.set_preset(StreamQualityPreset::Hd60);
        assert!(switched.is_some());
        ctrl.shared.record_abr_state(&abr.state());
        ctrl.refresh_snapshot(&mut snap);
        assert_eq!(
            snap.current_bitrate_bps,
            StreamQualityPreset::Hd60.initial_bitrate_bps()
        );
        assert_eq!(snap.abr_congestion_level, CongestionLevel::None);
    }

    #[test]
    fn test_engine_telemetry_abr_propagates_lock_free_into_inspector_snapshot() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let ctrl = CastEngineController::new(tx);
        let telemetry = EngineTelemetry::new();
        {
            let mut guard = ctrl
                .shared
                .telemetry
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(Arc::clone(&telemetry));
        }

        let mut snap = ctrl.snapshot();
        let gen_before = snap.meta_generation;

        // Simulate pipeline.observe_transport_stats() recording ABR state + encoder worker
        // applying update_bitrate() into lock-free EngineTelemetry atomics.
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::FullHd60);
        let congested = AdaptiveBitrateSample {
            transport: SinkTransportStats {
                audio_packets_sent: 240,
                audio_nacks_received: 32,
                audio_retransmits_sent: 32,
                avg_write_latency_us: 135_000,
                ..Default::default()
            },
            rtt_us: Some(140_000),
            wifi_signal_dbm: Some(-78),
            wifi_link_quality: Some(28),
            dropped_video_frames: 5,
            send_queue_depth: 13,
            send_queue_capacity: 16,
        };
        let new_bps = abr
            .observe(2_000_000_000, &congested)
            .expect("severe congestion must trigger ABR bitrate step-down");
        let state = abr.state();
        telemetry.record_abr_state(&state);
        // Simulate encoder worker applying a slightly quantized actual bitrate
        telemetry
            .current_bitrate_bps
            .store(new_bps.saturating_sub(50_000), Ordering::Relaxed);

        ctrl.refresh_snapshot(&mut snap);
        assert_eq!(snap.meta_generation, gen_before);
        assert_eq!(snap.target_bitrate_bps, state.target_bitrate_bps);
        assert_eq!(snap.current_bitrate_bps, new_bps.saturating_sub(50_000));
        assert_eq!(snap.abr_congestion_level, CongestionLevel::Severe);
        assert_eq!(snap.abr_adjustments_count, 1);
    }

    #[tokio::test]
    async fn test_pump_once_sync_tick_records_abr_state_to_telemetry_and_shared() {
        let demo = throwbeam_core::DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let dev = demo.discovered_device();
        let stop = SessionStop::new();
        let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel::<String>();

        let outcome = connect_and_drive_handshake(
            &dev,
            AirPlay2Auth::PairedCredential(demo.paired_credential()),
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::VideoAndAudio,
            1920,
            1080,
            tokio::time::Instant::now(),
            HandshakeTimeouts::DEFAULT,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;
        let mut connected = match outcome {
            HandshakeOutcome::Ready(c) => c,
            HandshakeOutcome::Cancelled => panic!("unexpected cancellation"),
            HandshakeOutcome::IdentityMismatch(msg) => {
                panic!("unexpected identity mismatch: {msg}")
            }
            HandshakeOutcome::Error(msg) => panic!("handshake failed: {msg}"),
        };

        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let telemetry = EngineTelemetry::new();
        let shared = SharedEngineState {
            current_session_id: AtomicU64::new(7),
            meta_generation: AtomicU64::new(1),
            active_sink_node_id: AtomicU32::new(NO_SINK_NODE_ID),
            abr_current_bitrate_bps: AtomicU32::new(0),
            abr_target_bitrate_bps: AtomicU32::new(0),
            abr_congestion_level: AtomicU8::new(CongestionLevel::None.as_u8()),
            abr_adjustments_count: AtomicU64::new(0),
            meta: Mutex::new(SessionMeta::default()),
            telemetry: Mutex::new(Some(Arc::clone(&telemetry))),
            ptp_fallback_devices: Mutex::new(HashSet::new()),
            active_endpoint: Mutex::new(None),
            last_teardown_endpoint: Mutex::new(None),
        };
        let mut pump = StreamPumpCtx {
            audio_ring: Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new()),
            audio_notify: Arc::new(Notify::new()),
            audio_batch: Vec::with_capacity(MAX_AUDIO_DRAIN_PER_BATCH),
            video_ring: Arc::new(FramePoolRingBuffer::<16>::new(64)),
            video_notify: Arc::new(Notify::new()),
            keyframe_requested: Arc::new(AtomicBool::new(false)),
            latest_avcc: Arc::new(Mutex::new(None)),
            avcc_generation: Arc::new(AtomicU64::new(0)),
            awaiting_idr: false,
            telemetry: Arc::clone(&telemetry),
            abr: Some(AdaptiveBitrateController::new(
                StreamQualityPreset::FullHd30,
            )),
            last_sent_avcc: None,
            seen_avcc_gen: 0,
            last_synced_timing: (
                connected.client.protocol().timing_mode(),
                connected.client.protocol().active_timing_protocol(),
                connected.client.protocol().timing_fallback_reason(),
                connected.client.protocol().clock_id(),
            ),
            last_synced_sink_node_id: None,
            event_tx: ev_tx,
            wifi_tick_counter: 0,
            // Expire immediately so pump_once executes the 4 Hz telemetry + ABR tick
            next_sync_at: tokio::time::Instant::now(),
            next_silence_at: tokio::time::Instant::now() + Duration::from_secs(10),
            local_rng: OsRng,
            session_err: None,
        };

        pump.pump_once(&mut connected.client, None, None, true, &shared, 7, &stop)
            .await;

        let t_snap = telemetry.snapshot();
        assert_eq!(
            t_snap.target_bitrate_bps,
            StreamQualityPreset::FullHd30.initial_bitrate_bps()
        );
        assert_eq!(
            shared.abr_target_bitrate_bps.load(Ordering::Relaxed),
            StreamQualityPreset::FullHd30.initial_bitrate_bps()
        );
        assert_eq!(t_snap.congestion_level(), CongestionLevel::None);

        best_effort_teardown(&mut connected.client, Duration::from_millis(300)).await;
        demo.shutdown().await;
    }

    #[tokio::test]
    async fn test_shared_ptp_fallback_cache_skips_ntp_on_retry_after_stalled_ntp_attempt() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let ctrl = CastEngineController::new(ev_tx);
        let shared = Arc::clone(&ctrl.shared);

        // Build a stalled listener that forces Attempt #1 (NtpWithPtpFallback) -> fallback to
        // PtpOnly -> Attempt #2 timeout error (simulating tvOS 30s NTP lockup).
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalled listener");
        let port = listener.local_addr().expect("addr").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);
        let server_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepted_bg.fetch_add(1, Ordering::AcqRel);
                held.push(stream);
            }
        });

        let dev_a = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            &[
                "deviceid=02:AA:BB:CC:DD:A1".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        let mut dev_b = dev_a.clone();
        dev_b.id = "02:AA:BB:CC:DD:B2".to_string();
        let mut dev_no_ptp = dev_a.clone();
        dev_no_ptp.features =
            throwbeam_core::AirPlayFeatures(throwbeam_core::AirPlayFeatures::SCREEN_MIRRORING);

        // Before any fallback, explicit NTP preference is preserved as NtpWithPtpFallback.
        assert_eq!(
            shared.resolve_initial_timing_preference(
                &dev_a,
                TimingProtocolPreference::NtpWithPtpFallback
            ),
            TimingProtocolPreference::NtpWithPtpFallback
        );

        let stop = SessionStop::new();
        let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel::<String>();
        let timeouts = HandshakeTimeouts {
            ntp_stall_fallback: Duration::from_millis(60),
            outer_connecting: Duration::from_millis(180),
            fallback_teardown: Duration::from_millis(20),
            cancel_teardown: Duration::from_millis(20),
        };
        let outcome = connect_and_drive_handshake(
            &dev_a,
            AirPlay2Auth::TransientPin3939,
            shared.resolve_initial_timing_preference(
                &dev_a,
                TimingProtocolPreference::NtpWithPtpFallback,
            ),
            SessionStreamMode::VideoAndAudio,
            1920,
            1080,
            tokio::time::Instant::now(),
            timeouts,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {
                shared.record_ptp_fallback_device(&dev_a.id);
            },
        )
        .await;
        match &outcome {
            HandshakeOutcome::Error(msg) => {
                assert!(
                    msg.contains("firewall") && msg.contains("UDP"),
                    "stalled NTP + failed PTP fallback must include firewall UDP hint, got: {msg}"
                );
                assert!(
                    !msg.to_ascii_lowercase().contains("airplay"),
                    "GUI error must never contain AirPlay branding: {msg}"
                );
            }
            HandshakeOutcome::Ready(_) => panic!("expected HandshakeOutcome::Error, got Ready"),
            HandshakeOutcome::Cancelled => {
                panic!("expected HandshakeOutcome::Error, got Cancelled")
            }
            HandshakeOutcome::IdentityMismatch(msg) => {
                panic!("expected HandshakeOutcome::Error, got IdentityMismatch: {msg}")
            }
        }
        assert_eq!(accepted.load(Ordering::Acquire), 2);

        // Even though Attempt #2 errored, dev_a is cached so a manual retry with
        // THROWBEAM_TIMING_PROTOCOL=ntp starts directly in PtpOnly (no re-poisoning tvOS)!
        assert_eq!(
            shared.resolve_initial_timing_preference(
                &dev_a,
                TimingProtocolPreference::NtpWithPtpFallback
            ),
            TimingProtocolPreference::PtpOnly
        );
        // Other modes & devices remain unaffected:
        assert_eq!(
            shared.resolve_initial_timing_preference(&dev_a, TimingProtocolPreference::NtpOnly),
            TimingProtocolPreference::NtpOnly
        );
        assert_eq!(
            shared.resolve_initial_timing_preference(
                &dev_a,
                TimingProtocolPreference::PtpWithNtpFallback
            ),
            TimingProtocolPreference::PtpWithNtpFallback
        );
        assert_eq!(
            shared.resolve_initial_timing_preference(
                &dev_b,
                TimingProtocolPreference::NtpWithPtpFallback
            ),
            TimingProtocolPreference::NtpWithPtpFallback
        );
        assert_eq!(
            shared.resolve_initial_timing_preference(
                &dev_no_ptp,
                TimingProtocolPreference::NtpWithPtpFallback
            ),
            TimingProtocolPreference::NtpWithPtpFallback
        );

        server_task.abort();
    }

    #[test]
    fn test_audio_only_capture_config_uses_virtual_sink_and_firewall_hint() {
        let cfg = build_audio_only_capture_config("Living Room", 44_100);
        assert!(cfg.uses_virtual_sink());
        assert!(cfg.manage_default_sink);
        assert_eq!(cfg.sample_rate, 44_100);
        assert!(!cfg.silence_pacing.enabled);
        assert_eq!(
            cfg.source,
            throwbeam_linux::AudioCaptureSource::VirtualSink {
                description: Some("ThrowBeam (Living Room)".to_string()),
            }
        );

        let blank_cfg = build_audio_only_capture_config("   ", 48_000);
        assert!(blank_cfg.uses_virtual_sink());
        assert!(blank_cfg.manage_default_sink);
        assert_eq!(blank_cfg.sample_rate, 48_000);
        assert!(!blank_cfg.silence_pacing.enabled);
        assert_eq!(
            blank_cfg.source,
            throwbeam_linux::AudioCaptureSource::VirtualSink {
                description: Some("ThrowBeam".to_string()),
            }
        );

        let plain = format_handshake_error("Handshake failed: timeout".to_string(), false);
        assert_eq!(plain, "Handshake failed: timeout");
        let hinted = format_handshake_error("Handshake failed: timeout".to_string(), true);
        assert!(hinted.contains("UFW"));
        assert!(hinted.contains("inbound LAN UDP"));
        assert!(!hinted.to_ascii_lowercase().contains("airplay"));
    }

    #[test]
    fn test_format_now_playing_line_sanitizes_and_formats() {
        assert_eq!(
            format_now_playing_line("Midnight City", "M83").as_deref(),
            Some("M83 — Midnight City")
        );
        assert_eq!(
            format_now_playing_line("  Ambient Track ", "").as_deref(),
            Some("Ambient Track")
        );
        assert_eq!(
            format_now_playing_line("", "Boards of Canada").as_deref(),
            Some("Boards of Canada")
        );
        assert_eq!(format_now_playing_line("   ", "\t\n"), None);
        assert_eq!(
            format_now_playing_line("\x1b[31mTitle\u{202E}", "Art\x07ist").as_deref(),
            Some("Artist — Title")
        );
    }

    #[tokio::test]
    async fn test_auth_mode_require_paired_identity_mismatch_and_mpris_forwarding() {
        use throwbeam_core::DemoLoopbackReceiver;

        let demo = DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let dev = demo.discovered_device();
        let stop = SessionStop::new();
        let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel::<String>();

        // 1. Verified Ed25519 Pair-Verify establishes SessionAuthMode::VerifiedEd25519
        let outcome_verified = connect_and_drive_handshake_with_policy(
            &dev,
            AirPlay2Auth::PairedCredential(demo.paired_credential()),
            true,
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::AudioOnly,
            0,
            0,
            tokio::time::Instant::now(),
            HandshakeTimeouts::DEFAULT,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;
        let mut connected = match outcome_verified {
            HandshakeOutcome::Ready(c) => c,
            other => panic!(
                "expected Ready for verified credential, got {}",
                match other {
                    HandshakeOutcome::Cancelled => "Cancelled".to_string(),
                    HandshakeOutcome::IdentityMismatch(m) => format!("IdentityMismatch({m})"),
                    HandshakeOutcome::Error(m) => format!("Error({m})"),
                    HandshakeOutcome::Ready(_) => unreachable!(),
                }
            ),
        };
        assert_eq!(connected.auth_mode, Some(SessionAuthMode::VerifiedEd25519));

        // 2. MPRIS Now Playing metadata + sanitized PNG artwork + progress forward over RTSP
        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let shared = SharedEngineState {
            current_session_id: AtomicU64::new(1),
            meta_generation: AtomicU64::new(1),
            active_sink_node_id: AtomicU32::new(NO_SINK_NODE_ID),
            abr_current_bitrate_bps: AtomicU32::new(0),
            abr_target_bitrate_bps: AtomicU32::new(0),
            abr_congestion_level: AtomicU8::new(CongestionLevel::None.as_u8()),
            abr_adjustments_count: AtomicU64::new(0),
            meta: Mutex::new(SessionMeta {
                phase: SessionPhase::Streaming,
                audio_only: true,
                ..Default::default()
            }),
            telemetry: Mutex::new(None),
            ptp_fallback_devices: Mutex::new(HashSet::new()),
            active_endpoint: Mutex::new(None),
            last_teardown_endpoint: Mutex::new(None),
        };
        let mut pump = StreamPumpCtx {
            audio_ring: Arc::new(ZeroCopyRingBuffer::new()),
            audio_notify: Arc::new(Notify::new()),
            audio_batch: Vec::new(),
            video_ring: Arc::new(FramePoolRingBuffer::new(64)),
            video_notify: Arc::new(Notify::new()),
            keyframe_requested: Arc::new(AtomicBool::new(false)),
            latest_avcc: Arc::new(Mutex::new(None)),
            avcc_generation: Arc::new(AtomicU64::new(0)),
            awaiting_idr: false,
            telemetry: EngineTelemetry::new(),
            abr: None,
            last_sent_avcc: None,
            seen_avcc_gen: 0,
            last_synced_timing: (None, None, None, 0),
            last_synced_sink_node_id: None,
            event_tx: ev_tx.clone(),
            wifi_tick_counter: 0,
            next_sync_at: tokio::time::Instant::now() + Duration::from_secs(10),
            next_silence_at: tokio::time::Instant::now() + Duration::from_secs(10),
            local_rng: OsRng,
            session_err: None,
        };
        let mut last_meta = None;
        let mut last_art = None;
        let sample_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];
        let np_update = NowPlayingUpdate {
            title: "Time".to_string(),
            artist: "Hans Zimmer".to_string(),
            album: "Inception".to_string(),
            position_us: 30_000_000,
            length_us: 275_000_000,
            playing: true,
            artwork_png: Some(sample_png.clone()),
        };
        apply_mpris_now_playing_update(
            np_update,
            &mut connected.client,
            &mut pump,
            &mut last_meta,
            &mut last_art,
            &shared,
            1,
            &stop,
            &ev_tx,
        )
        .await;

        // Drive receiver loop briefly so demo sink records all SET_PARAMETER payloads
        for _ in 0..8 {
            if demo.latest_metadata().is_some()
                && demo.latest_artwork().is_some()
                && demo.latest_progress().is_some()
            {
                break;
            }
            let _ = tokio::time::timeout(Duration::from_millis(40), connected.client.step()).await;
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            shared
                .meta
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .now_playing_line
                .as_deref(),
            Some("Hans Zimmer — Time")
        );
        let rx_meta = demo.latest_metadata().expect("demo sink received metadata");
        assert_eq!(rx_meta.title, "Time");
        assert_eq!(rx_meta.artist.as_deref(), Some("Hans Zimmer"));
        assert_eq!(rx_meta.album.as_deref(), Some("Inception"));
        let (rx_mime, rx_bytes) = demo.latest_artwork().expect("demo sink received artwork");
        assert_eq!(rx_mime, MIME_IMAGE_PNG);
        assert_eq!(rx_bytes, sample_png);
        assert!(demo.latest_progress().is_some());

        best_effort_teardown(&mut connected.client, Duration::from_millis(200)).await;
        drop(connected);

        // 3. recommended_auth_strategy_with_policy enforces require_verified_pairing policy
        let strategy_allow_transient = recommended_auth_strategy_with_policy(&dev, None, false);
        assert!(
            matches!(strategy_allow_transient, AirPlay2Auth::TransientPin3939),
            "require_paired = false on transient-capable device should allow TransientPin3939"
        );
        let strategy_require_paired = recommended_auth_strategy_with_policy(&dev, None, true);
        assert!(
            matches!(
                strategy_require_paired,
                AirPlay2Auth::InteractiveOnScreenPin
            ),
            "require_paired = true without saved credential must require InteractiveOnScreenPin"
        );
        let strategy_with_cred =
            recommended_auth_strategy_with_policy(&dev, Some(demo.paired_credential()), true);
        assert!(matches!(
            strategy_with_cred,
            AirPlay2Auth::PairedCredential(_)
        ));

        // 4. TransientPin3939 with require_paired = true is hard-blocked before streaming
        let outcome_blocked = connect_and_drive_handshake_with_policy(
            &dev,
            AirPlay2Auth::TransientPin3939,
            true,
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::AudioOnly,
            0,
            0,
            tokio::time::Instant::now(),
            HandshakeTimeouts::DEFAULT,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;
        match outcome_blocked {
            HandshakeOutcome::Error(msg) => {
                assert!(
                    msg.to_ascii_lowercase().contains("pair")
                        || msg.to_ascii_lowercase().contains("verified")
                        || msg.to_ascii_lowercase().contains("transient"),
                    "unexpected require_paired error text: {msg}"
                );
            }
            _ => panic!("require_paired = true must block unauthenticated TransientPin3939"),
        }

        // 5. Wrong stored Ed25519 device key triggers HandshakeOutcome::IdentityMismatch
        let mut wrong_cred = demo.paired_credential();
        wrong_cred.device_ltpk_hex = "11".repeat(32);
        let outcome_mismatch = connect_and_drive_handshake_with_policy(
            &dev,
            AirPlay2Auth::PairedCredential(wrong_cred),
            false,
            TimingProtocolPreference::NtpWithPtpFallback,
            SessionStreamMode::AudioOnly,
            0,
            0,
            tokio::time::Instant::now(),
            HandshakeTimeouts::DEFAULT,
            &stop,
            &mut pin_rx,
            || {},
            || {},
            |_| {},
            || {},
        )
        .await;
        assert!(
            matches!(outcome_mismatch, HandshakeOutcome::IdentityMismatch(_)),
            "wrong stored receiver Ed25519 key must produce HandshakeOutcome::IdentityMismatch without silent downgrade"
        );

        demo.shutdown().await;
    }

    #[test]
    fn test_is_transient_post_teardown_error_classification() {
        // Retryable RTSP busy / server errors
        for status in [453u16, 455, 500, 502, 503, 599] {
            assert!(
                is_transient_post_teardown_error(&CoreError::RtspStatus {
                    status,
                    message: format!("RTSP {status}"),
                }),
                "RTSP {status} must be classified as transient post-teardown error"
            );
        }

        // Non-retryable RTSP auth / client errors
        for status in [400u16, 401, 403, 404, 461, 470] {
            assert!(
                !is_transient_post_teardown_error(&CoreError::RtspStatus {
                    status,
                    message: format!("RTSP {status}"),
                }),
                "RTSP {status} must NOT be retried"
            );
        }

        // Retryable transport reset / refusal / pipe / EOF errors
        for msg in [
            "Connection reset by peer (os error 104)",
            "Connection refused (os error 111)",
            "Broken pipe (os error 32)",
            "unexpected EOF while reading HTTP/RTSP response headers",
            "receiver closed the RTSP control channel",
        ] {
            assert!(
                is_transient_post_teardown_error(&CoreError::Network(msg.to_string())),
                "Network error '{msg}' must be classified as transient post-teardown error"
            );
        }

        // Retryable HTTP 453 / 455 / 5xx on /pair-verify before any PIN prompt
        for msg in [
            "POST /pair-verify V2 returned HTTP status 453",
            "POST /pair-verify V2 returned HTTP status 455",
            "POST /pair-verify V2 returned HTTP status 503",
        ] {
            assert!(
                is_transient_post_teardown_error(&CoreError::PairingFailed(msg.to_string())),
                "PairingFailed busy status '{msg}' must be retryable"
            );
        }

        // Non-retryable security, PIN, crypto, and argument errors
        assert!(!is_transient_post_teardown_error(
            &CoreError::IdentityVerificationMismatch("Ed25519 key mismatch".to_string())
        ));
        assert!(!is_transient_post_teardown_error(
            &CoreError::PairingFailed(
                "POST /pair-verify V2 returned HTTP status 403 (rejected)".to_string()
            )
        ));
        assert!(!is_transient_post_teardown_error(
            &CoreError::PairingFailed("Pair-Setup M4 failed: TLV_ERROR Authentication".to_string())
        ));
        assert!(!is_transient_post_teardown_error(&CoreError::Crypto(
            "AEAD decrypt failed".to_string()
        )));
        assert!(!is_transient_post_teardown_error(
            &CoreError::InvalidArgument("invalid parameter".to_string())
        ));
    }

    #[tokio::test]
    async fn test_same_device_audio_video_handoff_suppresses_idle_flash_and_drains_prev_handle() {
        use std::sync::atomic::AtomicUsize;

        let demo = throwbeam_core::DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let dev = demo.discovered_device();
        let cred = demo.paired_credential();

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let ctrl = Arc::new(CastEngineController::new(ev_tx));

        let build_req = |mode: CaptureModeChoice| StartCastRequest {
            device: dev.clone(),
            capture_mode: mode,
            quality_preset: StreamQualityPreset::Auto,
            require_verified_pairing: true,
            stop_mirror_on_screen_lock: false,
            inhibit_sleep_while_casting: false,
            share_now_playing: false,
        };

        let spawn_demo_session =
            |ctx: StartSessionTaskCtx,
             cred: DeviceCredential,
             pw_stop_delay: Duration,
             prev_cleaned_flag: Option<Arc<AtomicBool>>,
             require_prev_cleaned: Option<Arc<AtomicBool>>,
             saw_handoff_stop: Arc<AtomicBool>,
             saw_handoff_start: Arc<AtomicBool>,
             active_sessions: Arc<AtomicUsize>| {
                tokio::spawn(async move {
                    let _ep_guard =
                        ActiveEndpointGuard::new(Arc::clone(&ctx.shared), ctx.session_id);
                    if let Some(req_clean) = require_prev_cleaned {
                        assert!(
                        req_clean.load(Ordering::Acquire),
                        "incoming session MUST NOT start until previous session finished teardown & virtual sink cleanup"
                    );
                    }
                    assert_eq!(
                        active_sessions.fetch_add(1, Ordering::AcqRel),
                        0,
                        "outgoing and incoming sessions must never overlap"
                    );
                    if ctx.is_same_device_handoff {
                        saw_handoff_start.store(true, Ordering::Release);
                    }

                    let target_name = friendly_device_name(&ctx.req.device);
                    let stream_mode = if ctx.req.capture_mode.is_audio_only() {
                        SessionStreamMode::AudioOnly
                    } else {
                        SessionStreamMode::VideoAndAudio
                    };
                    let mut pin_rx = ctx.pin_rx;
                    let outcome = connect_and_drive_handshake_with_handoff(
                        &ctx.req.device,
                        AirPlay2Auth::PairedCredential(cred),
                        true,
                        TimingProtocolPreference::PtpWithNtpFallback,
                        stream_mode,
                        1920,
                        1080,
                        tokio::time::Instant::now(),
                        HandshakeTimeouts::DEFAULT,
                        ctx.is_same_device_handoff
                            .then_some(SAME_DEVICE_HANDOFF_RETRY_BACKOFF),
                        &ctx.stop,
                        &mut pin_rx,
                        || {},
                        || {},
                        |_| {},
                        || {},
                    )
                    .await;
                    let mut client = match outcome {
                        HandshakeOutcome::Ready(c) => c.client,
                        HandshakeOutcome::Cancelled => {
                            active_sessions.fetch_sub(1, Ordering::AcqRel);
                            update_phase(
                                &ctx.shared,
                                ctx.session_id,
                                &ctx.event_tx,
                                SessionPhase::Idle,
                                None,
                            );
                            emit_session_event(
                                &ctx.shared,
                                ctx.session_id,
                                &ctx.event_tx,
                                EngineEvent::Stopped,
                            );
                            return;
                        }
                        HandshakeOutcome::IdentityMismatch(m) => {
                            panic!("unexpected identity mismatch: {m}")
                        }
                        HandshakeOutcome::Error(m) => panic!("unexpected handshake error: {m}"),
                    };

                    update_phase(
                        &ctx.shared,
                        ctx.session_id,
                        &ctx.event_tx,
                        SessionPhase::Streaming,
                        Some(target_name),
                    );

                    ctx.stop.wait().await;
                    if ctx.stop.is_same_device_handoff() {
                        saw_handoff_stop.store(true, Ordering::Release);
                    }

                    // Run full Stopping -> TEARDOWN -> virtual sink cleanup -> Idle -> Stopped teardown
                    update_phase(
                        &ctx.shared,
                        ctx.session_id,
                        &ctx.event_tx,
                        SessionPhase::Stopping,
                        None,
                    );
                    let td_budget = if ctx.stop.is_same_device_handoff() {
                        HANDOFF_TEARDOWN_TIMEOUT
                    } else {
                        NORMAL_TEARDOWN_TIMEOUT
                    };
                    best_effort_teardown(&mut client, td_budget).await;
                    ctx.shared
                        .record_teardown_endpoint((ctx.req.device.ip, ctx.req.device.port));

                    if !pw_stop_delay.is_zero() {
                        tokio::time::sleep(pw_stop_delay).await;
                    }
                    if let Some(flag) = prev_cleaned_flag {
                        flag.store(true, Ordering::Release);
                    }
                    active_sessions.fetch_sub(1, Ordering::AcqRel);

                    update_phase(
                        &ctx.shared,
                        ctx.session_id,
                        &ctx.event_tx,
                        SessionPhase::Idle,
                        None,
                    );
                    emit_session_event(
                        &ctx.shared,
                        ctx.session_id,
                        &ctx.event_tx,
                        EngineEvent::Stopped,
                    );
                })
            };

        let active_sessions = Arc::new(AtomicUsize::new(0));
        let audio_sink_cleaned = Arc::new(AtomicBool::new(false));
        let audio_saw_handoff_stop = Arc::new(AtomicBool::new(false));
        let audio_saw_handoff_start = Arc::new(AtomicBool::new(false));

        // 1. Start Audio-Only session (with simulated 1650 ms `pw_audio.stop()` teardown — longer
        //    than the old 1500 ms drain timeout and cleanly inside the new 3000 ms timeout!).
        ctrl.start_session_with_runner(build_req(CaptureModeChoice::AudioOnly), {
            let cred = cred.clone();
            let cleaned = Arc::clone(&audio_sink_cleaned);
            let saw_stop = Arc::clone(&audio_saw_handoff_stop);
            let saw_start = Arc::clone(&audio_saw_handoff_start);
            let active = Arc::clone(&active_sessions);
            move |ctx| {
                spawn_demo_session(
                    ctx,
                    cred,
                    Duration::from_millis(1650),
                    Some(cleaned),
                    None,
                    saw_stop,
                    saw_start,
                    active,
                )
            }
        })
        .await;

        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if ctrl.snapshot().phase == SessionPhase::Streaming {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Audio-Only session must reach Streaming");
        assert!(ctrl.snapshot().audio_only);
        assert!(!audio_saw_handoff_start.load(Ordering::Acquire));
        while ev_rx.try_recv().is_ok() {}

        // 2. Hand off Audio-Only -> PrimaryMonitor (Video) on the SAME DemoLoopbackReceiver while
        //    polling snapshots continuously to verify ZERO Stopping/Idle flash or Stopped event!
        let saw_spurious_disconnect = Arc::new(AtomicBool::new(false));
        let watcher_done = Arc::new(AtomicBool::new(false));
        let watcher_task = {
            let ctrl_obs = Arc::clone(&ctrl);
            let spurious = Arc::clone(&saw_spurious_disconnect);
            let done = Arc::clone(&watcher_done);
            tokio::spawn(async move {
                while !done.load(Ordering::Acquire) {
                    let snap = ctrl_obs.snapshot();
                    if matches!(snap.phase, SessionPhase::Stopping | SessionPhase::Idle)
                        || snap.active_device_id.is_none()
                    {
                        spurious.store(true, Ordering::Release);
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
        };

        let video_sink_cleaned = Arc::new(AtomicBool::new(false));
        let video_saw_handoff_stop = Arc::new(AtomicBool::new(false));
        let video_saw_handoff_start = Arc::new(AtomicBool::new(false));
        ctrl.start_session_with_runner(build_req(CaptureModeChoice::PrimaryMonitor), {
            let cred = cred.clone();
            let req_clean = Arc::clone(&audio_sink_cleaned);
            let vid_clean = Arc::clone(&video_sink_cleaned);
            let saw_stop = Arc::clone(&video_saw_handoff_stop);
            let saw_start = Arc::clone(&video_saw_handoff_start);
            let active = Arc::clone(&active_sessions);
            move |ctx| {
                spawn_demo_session(
                    ctx,
                    cred,
                    Duration::from_millis(120),
                    Some(vid_clean),
                    Some(req_clean),
                    saw_stop,
                    saw_start,
                    active,
                )
            }
        })
        .await;

        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if ctrl.snapshot().phase == SessionPhase::Streaming {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Video handoff session must reach Streaming");

        watcher_done.store(true, Ordering::Release);
        let _ = watcher_task.await;

        assert!(
            !saw_spurious_disconnect.load(Ordering::Acquire),
            "AudioOnly -> Video handoff must NEVER flash Stopping/Idle or clear active_device_id"
        );
        assert!(audio_saw_handoff_stop.load(Ordering::Acquire));
        assert!(audio_sink_cleaned.load(Ordering::Acquire));
        assert!(video_saw_handoff_start.load(Ordering::Acquire));
        let snap_video = ctrl.snapshot();
        assert_eq!(snap_video.phase, SessionPhase::Streaming);
        assert!(!snap_video.audio_only);
        assert_eq!(snap_video.active_mode, CaptureModeChoice::PrimaryMonitor);
        assert_eq!(
            snap_video.active_device_id.as_deref(),
            Some(dev.id.as_str())
        );

        let mut handoff_events = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            handoff_events.push(ev);
        }
        assert!(
            !handoff_events
                .iter()
                .any(|e| matches!(e, EngineEvent::Stopped)),
            "AudioOnly -> Video handoff must NEVER emit EngineEvent::Stopped, got: {handoff_events:?}"
        );

        // 3. Hand off Video -> Audio-Only on the SAME DemoLoopbackReceiver!
        let audio2_saw_handoff_stop = Arc::new(AtomicBool::new(false));
        let audio2_saw_handoff_start = Arc::new(AtomicBool::new(false));
        ctrl.start_session_with_runner(build_req(CaptureModeChoice::AudioOnly), {
            let cred = cred.clone();
            let req_clean = Arc::clone(&video_sink_cleaned);
            let saw_stop = Arc::clone(&audio2_saw_handoff_stop);
            let saw_start = Arc::clone(&audio2_saw_handoff_start);
            let active = Arc::clone(&active_sessions);
            move |ctx| {
                spawn_demo_session(
                    ctx,
                    cred,
                    Duration::from_millis(120),
                    None,
                    Some(req_clean),
                    saw_stop,
                    saw_start,
                    active,
                )
            }
        })
        .await;

        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if ctrl.snapshot().phase == SessionPhase::Streaming {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Video -> AudioOnly handoff must reach Streaming");

        assert!(video_saw_handoff_stop.load(Ordering::Acquire));
        assert!(video_sink_cleaned.load(Ordering::Acquire));
        assert!(audio2_saw_handoff_start.load(Ordering::Acquire));
        let snap_audio2 = ctrl.snapshot();
        assert_eq!(snap_audio2.phase, SessionPhase::Streaming);
        assert!(snap_audio2.audio_only);
        assert_eq!(snap_audio2.active_mode, CaptureModeChoice::AudioOnly);

        let mut rev_events = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            rev_events.push(ev);
        }
        assert!(
            !rev_events.iter().any(|e| matches!(e, EngineEvent::Stopped)),
            "Video -> AudioOnly handoff must NEVER emit EngineEvent::Stopped, got: {rev_events:?}"
        );

        // 4. Explicit request_stop() arriving mid-handoff drain MUST cleanly revert to Idle + Stopped!
        let cancel_ctrl = Arc::clone(&ctrl);
        let cancel_req = build_req(CaptureModeChoice::PrimaryMonitor);
        let handoff_fut = tokio::spawn(async move {
            cancel_ctrl
                .start_session_with_runner(cancel_req, |_| {
                    panic!("superseded start_session must not spawn a new task");
                })
                .await;
        });
        // Give start_session a moment to publish WaitingPortal and begin draining the 120 ms AudioOnly task
        tokio::time::sleep(Duration::from_millis(25)).await;
        ctrl.request_stop();
        handoff_fut.await.expect("cancelled handoff finishes");

        let final_snap = ctrl.snapshot();
        assert_eq!(
            final_snap.phase,
            SessionPhase::Idle,
            "request_stop() during handoff drain must transition cleanly to Idle"
        );
        assert!(final_snap.active_device_id.is_none());
        let mut stop_events = Vec::new();
        while let Ok(ev) = ev_rx.try_recv() {
            stop_events.push(ev);
        }
        assert!(
            stop_events
                .iter()
                .any(|e| matches!(e, EngineEvent::Stopped)),
            "request_stop() during handoff drain must emit EngineEvent::Stopped"
        );

        demo.shutdown().await;
    }

    #[tokio::test]
    async fn test_same_device_handoff_retries_once_on_transient_453_and_reset_never_on_mismatch_or_pin(
    ) {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let demo = throwbeam_core::DemoLoopbackReceiver::start()
            .await
            .expect("start demo loopback receiver");
        let demo_addr = demo.control_addr();
        let cred = demo.paired_credential();

        // 1. Simulated transient `453 Not Enough Bandwidth` on attempt #1 -> retry succeeds!
        {
            let proxy = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind 453 proxy");
            let mut dev = demo.discovered_device();
            dev.port = proxy.local_addr().expect("453 proxy addr").port();

            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_bg = Arc::clone(&accepted);
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut inbound, _)) = proxy.accept().await else {
                        break;
                    };
                    let idx = accepted_bg.fetch_add(1, Ordering::AcqRel) + 1;
                    if idx == 1 {
                        let mut buf = [0u8; 512];
                        let _ = tokio::time::timeout(
                            Duration::from_millis(200),
                            inbound.read(&mut buf),
                        )
                        .await;
                        let _ = inbound
                            .write_all(
                                b"HTTP/1.1 453 Not Enough Bandwidth\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                        drop(inbound);
                    } else {
                        if let Ok(mut upstream) = TcpStream::connect(demo_addr).await {
                            let _ =
                                tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                        }
                        break;
                    }
                }
            });

            let stop = SessionStop::new();
            let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel();
            let outcome = connect_and_drive_handshake_with_handoff(
                &dev,
                AirPlay2Auth::PairedCredential(cred.clone()),
                true,
                TimingProtocolPreference::PtpWithNtpFallback,
                SessionStreamMode::VideoAndAudio,
                1920,
                1080,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                Some(Duration::from_millis(40)),
                &stop,
                &mut pin_rx,
                || {},
                || {},
                |_| {},
                || {},
            )
            .await;

            match outcome {
                HandshakeOutcome::Ready(mut connected) => {
                    assert_eq!(accepted.load(Ordering::Acquire), 2);
                    assert!(connected.video_cipher.is_some());
                    best_effort_teardown(&mut connected.client, Duration::from_millis(200)).await;
                }
                HandshakeOutcome::Cancelled => panic!("unexpected cancel"),
                HandshakeOutcome::IdentityMismatch(m) => panic!("unexpected mismatch: {m}"),
                HandshakeOutcome::Error(m) => panic!("expected retry after 453 to succeed: {m}"),
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;
        }

        // 2. Simulated immediate post-teardown peer close / reset on attempt #1 -> retry succeeds!
        {
            let proxy = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind reset proxy");
            let mut dev = demo.discovered_device();
            dev.port = proxy.local_addr().expect("reset proxy addr").port();

            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_bg = Arc::clone(&accepted);
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((mut inbound, _)) = proxy.accept().await else {
                        break;
                    };
                    let idx = accepted_bg.fetch_add(1, Ordering::AcqRel) + 1;
                    if idx == 1 {
                        // Drop immediately without replying -> receiver closed control channel / EOF
                        drop(inbound);
                    } else {
                        if let Ok(mut upstream) = TcpStream::connect(demo_addr).await {
                            let _ =
                                tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                        }
                        break;
                    }
                }
            });

            let stop = SessionStop::new();
            let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel();
            let outcome = connect_and_drive_handshake_with_handoff(
                &dev,
                AirPlay2Auth::PairedCredential(cred.clone()),
                true,
                TimingProtocolPreference::PtpWithNtpFallback,
                SessionStreamMode::AudioOnly,
                0,
                0,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                Some(Duration::from_millis(40)),
                &stop,
                &mut pin_rx,
                || {},
                || {},
                |_| {},
                || {},
            )
            .await;

            match outcome {
                HandshakeOutcome::Ready(mut connected) => {
                    assert_eq!(accepted.load(Ordering::Acquire), 2);
                    assert!(connected.client.protocol().is_audio_only());
                    best_effort_teardown(&mut connected.client, Duration::from_millis(200)).await;
                }
                HandshakeOutcome::Cancelled => panic!("unexpected cancel"),
                HandshakeOutcome::IdentityMismatch(m) => panic!("unexpected mismatch: {m}"),
                HandshakeOutcome::Error(m) => {
                    panic!("expected retry after peer close/reset to succeed: {m}")
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;
        }

        // 3. Repeated resets retry AT MOST ONCE (2 total attempts); non-handoff tries only once!
        {
            let proxy = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind drop-all proxy");
            let mut dev = demo.discovered_device();
            dev.port = proxy.local_addr().expect("drop-all proxy addr").port();

            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_bg = Arc::clone(&accepted);
            let srv = tokio::spawn(async move {
                while let Ok((inbound, _)) = proxy.accept().await {
                    accepted_bg.fetch_add(1, Ordering::AcqRel);
                    drop(inbound);
                }
            });

            let stop = SessionStop::new();
            let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel();
            let outcome_handoff = connect_and_drive_handshake_with_handoff(
                &dev,
                AirPlay2Auth::PairedCredential(cred.clone()),
                true,
                TimingProtocolPreference::PtpWithNtpFallback,
                SessionStreamMode::VideoAndAudio,
                1920,
                1080,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                Some(Duration::from_millis(20)),
                &stop,
                &mut pin_rx,
                || {},
                || {},
                |_| {},
                || {},
            )
            .await;
            assert!(matches!(outcome_handoff, HandshakeOutcome::Error(_)));
            assert_eq!(
                accepted.load(Ordering::Acquire),
                2,
                "handoff retry must happen at most once"
            );

            accepted.store(0, Ordering::Release);
            let outcome_fresh = connect_and_drive_handshake_with_handoff(
                &dev,
                AirPlay2Auth::PairedCredential(cred.clone()),
                true,
                TimingProtocolPreference::PtpWithNtpFallback,
                SessionStreamMode::VideoAndAudio,
                1920,
                1080,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                None,
                &stop,
                &mut pin_rx,
                || {},
                || {},
                |_| {},
                || {},
            )
            .await;
            assert!(matches!(outcome_fresh, HandshakeOutcome::Error(_)));
            assert_eq!(
                accepted.load(Ordering::Acquire),
                1,
                "non-handoff connect must not perform handoff retry"
            );

            // Cancellation during the retry backoff aborts immediately!
            let cancel_stop = SessionStop::new();
            let stop_bg = Arc::clone(&cancel_stop);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(35)).await;
                stop_bg.trigger();
            });
            let started = tokio::time::Instant::now();
            let outcome_cancel = connect_and_drive_handshake_with_handoff(
                &dev,
                AirPlay2Auth::PairedCredential(cred.clone()),
                true,
                TimingProtocolPreference::PtpWithNtpFallback,
                SessionStreamMode::VideoAndAudio,
                1920,
                1080,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                Some(Duration::from_secs(5)),
                &cancel_stop,
                &mut pin_rx,
                || {},
                || {},
                |_| {},
                || {},
            )
            .await;
            assert!(matches!(outcome_cancel, HandshakeOutcome::Cancelled));
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "retry backoff must cancel promptly on stop.trigger()"
            );

            srv.abort();
        }

        // 4. IdentityMismatch MUST NEVER retry even when handoff_retry_backoff is Some!
        {
            let proxy = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mismatch proxy");
            let mut dev = demo.discovered_device();
            dev.port = proxy.local_addr().expect("mismatch proxy addr").port();

            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_bg = Arc::clone(&accepted);
            let srv = tokio::spawn(async move {
                while let Ok((mut inbound, _)) = proxy.accept().await {
                    accepted_bg.fetch_add(1, Ordering::AcqRel);
                    if let Ok(mut upstream) = TcpStream::connect(demo_addr).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                    }
                }
            });

            let mut wrong_cred = cred.clone();
            wrong_cred.device_ltpk_hex = "22".repeat(32);
            let stop = SessionStop::new();
            let (_pin_tx, mut pin_rx) = mpsc::unbounded_channel();
            let outcome = connect_and_drive_handshake_with_handoff(
                &dev,
                AirPlay2Auth::PairedCredential(wrong_cred),
                false,
                TimingProtocolPreference::PtpWithNtpFallback,
                SessionStreamMode::VideoAndAudio,
                1920,
                1080,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                Some(Duration::from_millis(20)),
                &stop,
                &mut pin_rx,
                || {},
                || {},
                |_| {},
                || {},
            )
            .await;
            assert!(matches!(outcome, HandshakeOutcome::IdentityMismatch(_)));
            assert_eq!(
                accepted.load(Ordering::Acquire),
                1,
                "IdentityMismatch must NEVER retry"
            );
            srv.abort();
        }

        // 5. WaitingPin rejection MUST NEVER retry even when handoff_retry_backoff is Some!
        {
            let proxy = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind pin reject listener");
            let mut dev = demo.discovered_device();
            dev.port = proxy.local_addr().expect("pin reject addr").port();

            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_bg = Arc::clone(&accepted);
            let srv = tokio::spawn(async move {
                while let Ok((mut stream, _)) = proxy.accept().await {
                    accepted_bg.fetch_add(1, Ordering::AcqRel);
                    let mut req_buf = [0u8; 1024];
                    let n = stream.read(&mut req_buf).await.unwrap_or(0);
                    if String::from_utf8_lossy(&req_buf[..n]).contains("/pair-pin-start") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        let mut m1_buf = [0u8; 1024];
                        let _ = stream.read(&mut m1_buf).await;
                        // Even if the receiver drops or returns 503 after PIN submission, never retry!
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                    }
                    drop(stream);
                }
            });

            let stop = SessionStop::new();
            let (pin_tx, mut pin_rx) = mpsc::unbounded_channel();
            let outcome = connect_and_drive_handshake_with_handoff(
                &dev,
                AirPlay2Auth::InteractiveOnScreenPin,
                false,
                TimingProtocolPreference::PtpWithNtpFallback,
                SessionStreamMode::VideoAndAudio,
                1920,
                1080,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                Some(Duration::from_millis(20)),
                &stop,
                &mut pin_rx,
                move || {
                    let _ = pin_tx.send("1234".to_string());
                },
                || {},
                |_| {},
                || {},
            )
            .await;
            assert!(matches!(outcome, HandshakeOutcome::Error(_)));
            assert_eq!(
                accepted.load(Ordering::Acquire),
                1,
                "WaitingPin rejection must NEVER retry"
            );
            srv.abort();
        }

        demo.shutdown().await;
    }
}
