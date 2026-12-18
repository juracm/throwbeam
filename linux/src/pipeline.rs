// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! End-to-end Linux screen-mirroring capture, encoding, and AirPlay 2 streaming pipeline.
//!
//! [`LinuxCastPipeline`] coordinates Wayland `ScreenCast` portals, PipeWire video/audio capture,
//! background H.264 encoding (with static-screen keepalive repeats and live source hot-swapping),
//! lock-free ring buffers, and [`EngineTelemetry`] counters driven over `TokioAirPlay2Client`.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ashpd::WindowIdentifier;
use serde::{Deserialize, Serialize};
use throwbeam_core::{
    AdaptiveBitrateController, AdaptiveBitrateSample, AdaptiveBitrateState, AudioFrame,
    AudioIsolationTarget, CaptureTargetMode, CongestionLevel, CoreError, FramePoolRingBuffer,
    PixelFormat, StreamQualityPreset, TimestampNs, ZeroCopyRingBuffer,
};
use tokio::sync::Notify;

use crate::clock::MonotonicClockBase;
use crate::encoder::{
    clamp_encoder_bitrate_bps, create_h264_encoder, EncoderConfig, EncoderPreference,
    H264VideoEncoder,
};
use crate::portal::{open_screencast_session, PortalRestoreTokenStore, PortalStreamHandle};
use crate::pw_audio::{
    normalize_audio_sample_rate, AudioCaptureSource, PipeWireAudioCapture,
    StandaloneAudioCaptureConfig,
};
use crate::pw_video::{CapturedVideoEnvelope, PipeWireVideoCapture};
use crate::{LinuxCodecBackend, WifiLinkMetrics};

/// Lock-free runtime telemetry counters shared between the capture/encode pipeline,
/// `throwbeam-cli cast`, and `throwbeam-gui`'s 4 Hz **Engine Inspector** view.
#[derive(Debug, Default)]
pub struct EngineTelemetry {
    pub capture_frames_received: AtomicU64,
    pub encoded_frames: AtomicU64,
    pub static_keepalive_frames: AtomicU64,
    pub ring_overruns: AtomicU64,
    pub last_encode_latency_us: AtomicU64,
    pub avg_encode_latency_us: AtomicU64,
    pub encode_latency_samples: AtomicU64,
    pub video_frames_sent: AtomicU64,
    pub video_bytes_sent: AtomicU64,
    pub audio_packets_sent: AtomicU64,
    pub audio_nacks_received: AtomicU64,
    pub audio_retransmits_sent: AtomicU64,
    pub feedback_heartbeats_sent: AtomicU64,
    pub canvas_width: AtomicU32,
    pub canvas_height: AtomicU32,
    pub wifi_signal_dbm: AtomicI32,
    pub wifi_link_quality: AtomicI32,
    pub capture_is_dmabuf: AtomicBool,
    pub audio_active_links: AtomicU32,
    pub audio_peak_level_permille: AtomicU32,
    pub current_bitrate_bps: AtomicU32,
    pub target_bitrate_bps: AtomicU32,
    pub abr_congestion_level: AtomicU8,
    pub abr_adjustments_count: AtomicU64,
    pub audio_only_mode: AtomicBool,
}

/// Serializable point-in-time snapshot of [`EngineTelemetry`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineTelemetrySnapshot {
    pub capture_frames_received: u64,
    pub encoded_frames: u64,
    pub static_keepalive_frames: u64,
    pub ring_overruns: u64,
    pub last_encode_latency_us: u64,
    pub avg_encode_latency_us: u64,
    pub video_frames_sent: u64,
    pub video_bytes_sent: u64,
    pub audio_packets_sent: u64,
    pub audio_nacks_received: u64,
    pub audio_retransmits_sent: u64,
    pub feedback_heartbeats_sent: u64,
    pub canvas_width: u32,
    pub canvas_height: u32,
    pub wifi_signal_dbm: i32,
    pub wifi_link_quality: i32,
    pub capture_is_dmabuf: bool,
    pub audio_active_links: u32,
    pub audio_peak_level_permille: u32,
    #[serde(default)]
    pub current_bitrate_bps: u32,
    #[serde(default)]
    pub target_bitrate_bps: u32,
    #[serde(default)]
    pub abr_congestion_level: u8,
    #[serde(default)]
    pub abr_adjustments_count: u64,
    #[serde(default)]
    pub audio_only_mode: bool,
}

impl EngineTelemetrySnapshot {
    /// Decodes [`Self::abr_congestion_level`] into a typed [`CongestionLevel`].
    #[inline]
    pub const fn congestion_level(&self) -> CongestionLevel {
        CongestionLevel::from_u8(self.abr_congestion_level)
    }
}

impl EngineTelemetry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn record_encode_latency_us(&self, us: u64) {
        self.last_encode_latency_us.store(us, Ordering::Relaxed);
        let n = self.encode_latency_samples.fetch_add(1, Ordering::Relaxed) + 1;
        let prev = self.avg_encode_latency_us.load(Ordering::Relaxed);
        let next = if n == 1 {
            us
        } else {
            // Smooth rolling average
            (prev.saturating_mul(7).saturating_add(us)) / 8
        };
        self.avg_encode_latency_us.store(next, Ordering::Relaxed);
    }

    pub fn record_wifi(&self, wifi: &WifiLinkMetrics) {
        self.wifi_signal_dbm
            .store(wifi.signal_dbm, Ordering::Relaxed);
        self.wifi_link_quality
            .store(wifi.link_quality, Ordering::Relaxed);
    }

    /// Records the latest [`AdaptiveBitrateState`] into lock-free atomic counters for 4 Hz UI
    /// polling and CLI telemetry without mutex contention or heap allocation.
    pub fn record_abr_state(&self, state: &AdaptiveBitrateState) {
        self.current_bitrate_bps
            .store(state.current_bitrate_bps, Ordering::Relaxed);
        self.target_bitrate_bps
            .store(state.target_bitrate_bps, Ordering::Relaxed);
        self.abr_congestion_level
            .store(state.congestion_level.as_u8(), Ordering::Relaxed);
        self.abr_adjustments_count
            .store(state.adjustments_count, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> EngineTelemetrySnapshot {
        EngineTelemetrySnapshot {
            capture_frames_received: self.capture_frames_received.load(Ordering::Relaxed),
            encoded_frames: self.encoded_frames.load(Ordering::Relaxed),
            static_keepalive_frames: self.static_keepalive_frames.load(Ordering::Relaxed),
            ring_overruns: self.ring_overruns.load(Ordering::Relaxed),
            last_encode_latency_us: self.last_encode_latency_us.load(Ordering::Relaxed),
            avg_encode_latency_us: self.avg_encode_latency_us.load(Ordering::Relaxed),
            video_frames_sent: self.video_frames_sent.load(Ordering::Relaxed),
            video_bytes_sent: self.video_bytes_sent.load(Ordering::Relaxed),
            audio_packets_sent: self.audio_packets_sent.load(Ordering::Relaxed),
            audio_nacks_received: self.audio_nacks_received.load(Ordering::Relaxed),
            audio_retransmits_sent: self.audio_retransmits_sent.load(Ordering::Relaxed),
            feedback_heartbeats_sent: self.feedback_heartbeats_sent.load(Ordering::Relaxed),
            canvas_width: self.canvas_width.load(Ordering::Relaxed),
            canvas_height: self.canvas_height.load(Ordering::Relaxed),
            wifi_signal_dbm: self.wifi_signal_dbm.load(Ordering::Relaxed),
            wifi_link_quality: self.wifi_link_quality.load(Ordering::Relaxed),
            capture_is_dmabuf: self.capture_is_dmabuf.load(Ordering::Relaxed),
            audio_active_links: self.audio_active_links.load(Ordering::Relaxed),
            audio_peak_level_permille: self.audio_peak_level_permille.load(Ordering::Relaxed),
            current_bitrate_bps: self.current_bitrate_bps.load(Ordering::Relaxed),
            target_bitrate_bps: self.target_bitrate_bps.load(Ordering::Relaxed),
            abr_congestion_level: self.abr_congestion_level.load(Ordering::Relaxed),
            abr_adjustments_count: self.abr_adjustments_count.load(Ordering::Relaxed),
            audio_only_mode: self.audio_only_mode.load(Ordering::Relaxed),
        }
    }
}

/// Configuration for launching a full zero-copy Linux capture & hardware encode pipeline.
#[derive(Debug, Clone)]
pub struct LinuxCastPipelineConfig {
    pub capture_mode: CaptureTargetMode,
    /// `None` disables audio capture (`--audio-app none`).
    pub audio_target: Option<throwbeam_core::AudioIsolationTarget>,
    /// Target PipeWire capture sample rate (`48,000 Hz` native zero-resample by default, or `44,100 Hz` fallback).
    pub audio_sample_rate: u32,
    pub encoder_preference: EncoderPreference,
    pub fps: u32,
    /// Static-screen keepalive interval (default `100 ms` = `10 Hz` for `tvOS 27.2`).
    pub static_keepalive_interval: Duration,
    /// Optional explicit canvas dimensions; `None` selects `1920x1080` or `1280x720` via Wi-Fi RSSI.
    pub override_canvas: Option<(u32, u32)>,
    /// Whether to load/persist the Wayland ScreenCast `restore_token` in `$XDG_STATE_HOME/throwbeam/`.
    pub use_restore_token: bool,
    /// Optional friendly description for the virtual PipeWire ThrowBeam audio output sink
    /// (e.g., `"ThrowBeam (Living Room)"` shown in GNOME Sound Settings & Quick Settings).
    pub virtual_sink_description: Option<String>,
}

impl Default for LinuxCastPipelineConfig {
    fn default() -> Self {
        Self {
            capture_mode: CaptureTargetMode::PrimaryMonitor { connector: None },
            audio_target: Some(throwbeam_core::AudioIsolationTarget::SystemMix {
                mute_local_speakers: false,
            }),
            audio_sample_rate: throwbeam_core::AUDIO_SAMPLE_RATE_48K,
            encoder_preference: EncoderPreference::Auto,
            fps: 60,
            static_keepalive_interval: Duration::from_millis(100),
            override_canvas: None,
            use_restore_token: true,
            virtual_sink_description: None,
        }
    }
}

/// Additive launch options wrapping [`LinuxCastPipelineConfig`] with [`StreamQualityPreset`]
/// and standalone audio-only mode selection without breaking existing struct literals.
#[derive(Debug, Clone)]
pub struct LinuxCastPipelineOptions {
    /// Base video/audio/portal pipeline configuration.
    pub config: LinuxCastPipelineConfig,
    /// Quality preset governing canvas geometry, target FPS, and ABR `[min, max]` envelope.
    pub quality_preset: StreamQualityPreset,
    /// When `true`, bypasses Wayland ScreenCast portal, PipeWire video capture, and H.264
    /// encoding and starts standalone PipeWire audio capture only.
    pub audio_only: bool,
    /// When `true`, honors `config.fps` verbatim instead of adopting `quality_preset.target_fps()`.
    pub explicit_fps: bool,
    /// Optional explicit standalone PipeWire audio capture config used when `audio_only == true`.
    /// When `None`, derived from `config.audio_target`, `config.audio_sample_rate`, and
    /// `config.virtual_sink_description`.
    pub standalone_audio_config: Option<StandaloneAudioCaptureConfig>,
}

impl Default for LinuxCastPipelineOptions {
    fn default() -> Self {
        Self {
            config: LinuxCastPipelineConfig::default(),
            quality_preset: StreamQualityPreset::Auto,
            audio_only: false,
            explicit_fps: false,
            standalone_audio_config: None,
        }
    }
}

impl LinuxCastPipelineOptions {
    /// Wraps an existing [`LinuxCastPipelineConfig`] using [`StreamQualityPreset::Auto`] and
    /// preserving `config.fps` verbatim (identical to [`LinuxCastPipeline::start`]).
    pub fn from_config(config: LinuxCastPipelineConfig) -> Self {
        Self {
            config,
            quality_preset: StreamQualityPreset::Auto,
            audio_only: false,
            explicit_fps: true,
            standalone_audio_config: None,
        }
    }

    /// Wraps an existing [`LinuxCastPipelineConfig`] with an explicit [`StreamQualityPreset`].
    pub fn with_quality(
        config: LinuxCastPipelineConfig,
        quality_preset: StreamQualityPreset,
    ) -> Self {
        Self {
            config,
            quality_preset,
            audio_only: false,
            explicit_fps: false,
            standalone_audio_config: None,
        }
    }

    /// Builds audio-only launch options backed by `audio_cfg` (zero portal prompt or video encoder).
    pub fn audio_only(audio_cfg: StandaloneAudioCaptureConfig) -> Self {
        let config = LinuxCastPipelineConfig {
            audio_sample_rate: normalize_audio_sample_rate(audio_cfg.sample_rate),
            ..LinuxCastPipelineConfig::default()
        };
        Self {
            config,
            quality_preset: StreamQualityPreset::Auto,
            audio_only: true,
            explicit_fps: false,
            standalone_audio_config: Some(audio_cfg),
        }
    }

    /// Builds default audio-only launch options backed by ThrowBeam's virtual output sink
    /// (`throwbeam_virtual_sink`, `manage_default_sink = true`, muting local speakers and
    /// restoring cleanly on stop).
    pub fn audio_only_virtual_sink(description: Option<String>, sample_rate: u32) -> Self {
        let desc = description
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ThrowBeam".to_string());
        Self::audio_only(
            StandaloneAudioCaptureConfig::virtual_sink(Some(desc))
                .with_sample_rate(sample_rate)
                .with_manage_default_sink(true)
                .without_silence_pacing(),
        )
    }

    /// Sets the target [`StreamQualityPreset`].
    pub const fn quality_preset(mut self, quality_preset: StreamQualityPreset) -> Self {
        self.quality_preset = quality_preset;
        self
    }

    /// Enables or disables audio-only mode.
    pub const fn set_audio_only(mut self, audio_only: bool) -> Self {
        self.audio_only = audio_only;
        self
    }

    /// Controls whether `config.fps` overrides `quality_preset.target_fps()`.
    pub const fn with_explicit_fps(mut self, explicit_fps: bool) -> Self {
        self.explicit_fps = explicit_fps;
        self
    }

    /// Overrides the standalone PipeWire audio configuration used in audio-only mode.
    pub fn with_standalone_audio_config(mut self, audio_cfg: StandaloneAudioCaptureConfig) -> Self {
        self.standalone_audio_config = Some(audio_cfg);
        self
    }
}

/// Resolves the initial [`EncoderConfig`] from pipeline configuration, [`StreamQualityPreset`],
/// explicit FPS override flag, and host Wi-Fi metrics.
pub fn resolve_encoder_config(
    cfg: &LinuxCastPipelineConfig,
    quality_preset: StreamQualityPreset,
    explicit_fps: bool,
    wifi: &WifiLinkMetrics,
) -> EncoderConfig {
    let mut enc = EncoderConfig::from_quality_preset(quality_preset);

    let (canvas_w, canvas_h) = if let Some(dims) = cfg.override_canvas {
        dims
    } else if let CaptureTargetMode::VirtualExtendedDisplay { width, height, .. } =
        &cfg.capture_mode
    {
        (*width, *height)
    } else if quality_preset == StreamQualityPreset::Auto {
        if wifi.recommended_initial_resolution() == "1080p" {
            (1920, 1080)
        } else {
            (1280, 720)
        }
    } else {
        quality_preset.canvas_dimensions()
    };

    let fps = if explicit_fps {
        cfg.fps.clamp(1, 60)
    } else {
        quality_preset.target_fps()
    };

    enc.width = canvas_w;
    enc.height = canvas_h;
    enc.fps = fps;
    enc.gop_size = fps.saturating_mul(2);
    if quality_preset == StreamQualityPreset::Auto && canvas_w < 1920 {
        enc.bitrate_bps = StreamQualityPreset::Hd60.initial_bitrate_bps();
    }
    enc
}

/// Resolves the [`StandaloneAudioCaptureConfig`] used when launching [`LinuxCastPipeline`] in
/// audio-only mode (`options.audio_only == true`).
///
/// When no explicit `standalone_audio_config` override is provided, system-wide audio targets
/// default to ThrowBeam's virtual output sink (`throwbeam_virtual_sink`, `manage_default_sink = true`,
/// zero silence-pacer mutex contention) so desktop Sound Settings shows ThrowBeam and mutes local
/// laptop speakers identically to Mirror Display.
pub fn resolve_standalone_audio_config(
    options: &LinuxCastPipelineOptions,
) -> Result<StandaloneAudioCaptureConfig, CoreError> {
    if let Some(cfg) = options.standalone_audio_config.clone() {
        let sr = normalize_audio_sample_rate(cfg.sample_rate);
        return Ok(cfg.with_sample_rate(sr));
    }
    let target = options.config.audio_target.clone().ok_or_else(|| {
        CoreError::InvalidArgument(
            "audio-only pipeline requires an active audio capture target".to_string(),
        )
    })?;
    match target {
        AudioIsolationTarget::SystemMix { .. } => {
            let desc = options
                .config
                .virtual_sink_description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| Some("ThrowBeam".to_string()));
            Ok(StandaloneAudioCaptureConfig::virtual_sink(desc)
                .with_sample_rate(options.config.audio_sample_rate)
                .with_manage_default_sink(true)
                .without_silence_pacing())
        }
        other => Ok(StandaloneAudioCaptureConfig::for_target(
            other,
            options.config.virtual_sink_description.clone(),
        )
        .with_sample_rate(options.config.audio_sample_rate)),
    }
}

#[inline]
const fn quality_preset_to_u8(preset: StreamQualityPreset) -> u8 {
    match preset {
        StreamQualityPreset::Auto => 0,
        StreamQualityPreset::FullHd60 => 1,
        StreamQualityPreset::FullHd30 => 2,
        StreamQualityPreset::Hd60 => 3,
    }
}

#[inline]
const fn quality_preset_from_u8(val: u8) -> StreamQualityPreset {
    match val {
        1 => StreamQualityPreset::FullHd60,
        2 => StreamQualityPreset::FullHd30,
        3 => StreamQualityPreset::Hd60,
        _ => StreamQualityPreset::Auto,
    }
}

/// Lock-free `(generation << 1) | ended` watch word shared between [`LinuxCastPipeline`],
/// [`PipeWireVideoCapture`] / [`PortalStreamHandle`], and `run_encoder_worker`.
///
/// Packing the capture generation and ended bit into a single `AtomicU64` ensures:
/// 1. Closing a shared window atomically suppresses encoder static-screen frame repeats
///    (`repeat_last_frame`) immediately without stealing `keyframe_requested`.
/// 2. Hot-swapping `SingleWindow <-> PrimaryMonitor` advances the generation so late events or
///    queued frames from a previous source can never taint or prematurely repeat on the new source.
#[derive(Debug, Default)]
pub(crate) struct VideoSourceWatchState {
    state_word: AtomicU64,
}

impl VideoSourceWatchState {
    pub(crate) fn new(initial_generation: u64) -> Arc<Self> {
        Arc::new(Self {
            state_word: AtomicU64::new(initial_generation << 1),
        })
    }

    #[inline]
    pub(crate) fn active_generation(&self) -> u64 {
        self.state_word.load(Ordering::Acquire) >> 1
    }

    #[inline]
    pub(crate) fn is_active_ended(&self) -> bool {
        (self.state_word.load(Ordering::Acquire) & 1) != 0
    }

    #[inline]
    pub(crate) fn activate_generation(&self, generation: u64, ended: bool) {
        self.state_word
            .store((generation << 1) | u64::from(ended), Ordering::Release);
    }

    #[inline]
    pub(crate) fn mark_generation_ended(&self, generation: u64) -> bool {
        self.state_word
            .compare_exchange(
                generation << 1,
                (generation << 1) | 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    #[inline]
    pub(crate) fn can_repeat_for_generation(&self, encoded_generation: u64) -> bool {
        encoded_generation != 0
            && self.state_word.load(Ordering::Acquire) == (encoded_generation << 1)
    }
}

/// Synchronously drains any unconsumed `Notify::notify_one()` permit left over from a previous
/// capture stream generation before activating a newly hot-swapped source.
fn consume_notify_permit(notify: &Notify) {
    let fut = notify.notified();
    let mut pinned = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let _ = std::future::Future::poll(pinned.as_mut(), &mut cx);
}

/// Per-slot byte capacity in the lock-free `FramePoolRingBuffer<16>` video ring (`2 MiB`,
/// matching `VaApiEncoder`'s `1920x1088` coded buffer so complex high-contrast text IDRs can
/// never be rejected into a `keyframe_requested` infinite dropout loop).
pub const VIDEO_RING_SLOT_CAPACITY_BYTES: usize = 2 * 1024 * 1024;

/// Running end-to-end Linux capture + encode pipeline feeding lock-free `FramePoolRingBuffer<16>`
/// (video) and `ZeroCopyRingBuffer<AudioFrame, 64>` (audio) for `TokioAirPlay2Client`.
pub struct LinuxCastPipeline {
    backend: Option<LinuxCodecBackend>,
    encoder_label: String,
    canvas_dims: (u32, u32),
    fps: u32,
    audio_only: bool,
    quality_preset: AtomicU8,
    desired_bitrate_bps: Arc<AtomicU32>,
    abr_controller: Mutex<AdaptiveBitrateController>,
    prefer_dmabuf: bool,
    audio_target: Option<throwbeam_core::AudioIsolationTarget>,
    audio_sample_rate: u32,
    virtual_sink_description: Option<String>,
    standalone_audio_config: Option<StandaloneAudioCaptureConfig>,
    clock_base: Arc<MonotonicClockBase>,
    frame_tx: Option<mpsc::SyncSender<CapturedVideoEnvelope>>,
    video_ring: Arc<FramePoolRingBuffer<16>>,
    video_notify: Arc<Notify>,
    source_ended_notify: Arc<Notify>,
    source_watch: Arc<VideoSourceWatchState>,
    next_source_generation: u64,
    audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
    audio_notify: Arc<Notify>,
    telemetry: Arc<EngineTelemetry>,
    latest_avcc: Arc<Mutex<Option<Vec<u8>>>>,
    avcc_generation: Arc<AtomicU64>,
    keyframe_requested: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    pw_video: Option<PipeWireVideoCapture>,
    pw_audio: Option<PipeWireAudioCapture>,
    encoder_thread: Option<JoinHandle<()>>,
    portal: Option<PortalStreamHandle>,
}

impl LinuxCastPipeline {
    /// Opens the Wayland ScreenCast portal, initializes the highest-priority H.264 encoder
    /// (`VA-API EncSliceLP` -> `libopenh264.so.8` -> runtime-loaded `libx264`), and starts
    /// PipeWire video + optional audio capture threads sharing `clock_base`.
    pub async fn start(
        cfg: LinuxCastPipelineConfig,
        window_id: Option<WindowIdentifier>,
        clock_base: Arc<MonotonicClockBase>,
    ) -> Result<Self, CoreError> {
        Self::start_with_options(
            LinuxCastPipelineOptions::from_config(cfg),
            window_id,
            clock_base,
        )
        .await
    }

    /// Launches the Linux capture & encode pipeline using an explicit [`StreamQualityPreset`]
    /// (`Auto`, `1080p60`, `1080p30`, or `720p60`) with closed-loop ABR initialized to that preset.
    pub async fn start_with_quality(
        cfg: LinuxCastPipelineConfig,
        quality_preset: StreamQualityPreset,
        window_id: Option<WindowIdentifier>,
        clock_base: Arc<MonotonicClockBase>,
    ) -> Result<Self, CoreError> {
        Self::start_with_options(
            LinuxCastPipelineOptions::with_quality(cfg, quality_preset),
            window_id,
            clock_base,
        )
        .await
    }

    /// Launches a standalone audio-only PipeWire capture pipeline via
    /// [`PipeWireAudioCapture::start_standalone`] with **zero** Wayland `xdg-desktop-portal`
    /// `ScreenCast` prompt, zero video capture, and zero H.264 encoder allocation.
    pub async fn start_audio_only(
        audio_cfg: StandaloneAudioCaptureConfig,
        clock_base: Arc<MonotonicClockBase>,
    ) -> Result<Self, CoreError> {
        let telemetry = EngineTelemetry::new();
        let wifi = WifiLinkMetrics::read_from_proc();
        telemetry.record_wifi(&wifi);
        telemetry.audio_only_mode.store(true, Ordering::Relaxed);

        let audio_sample_rate = normalize_audio_sample_rate(audio_cfg.sample_rate);
        let normalized_cfg = audio_cfg.with_sample_rate(audio_sample_rate);
        let virtual_sink_description = match &normalized_cfg.source {
            AudioCaptureSource::VirtualSink { description } => description.clone(),
            _ => None,
        };
        let saved_audio_target = match &normalized_cfg.source {
            AudioCaptureSource::IsolatedTarget(target) => Some(target.clone()),
            AudioCaptureSource::VirtualSink { .. } => Some(AudioIsolationTarget::SystemMix {
                mute_local_speakers: true,
            }),
            AudioCaptureSource::DefaultSinkMonitor | AudioCaptureSource::PreMuteSystemMix => {
                Some(AudioIsolationTarget::SystemMix {
                    mute_local_speakers: false,
                })
            }
        };

        // Zero-byte payload pool in audio-only mode (avoids allocating 32 MiB of unused video slots)
        let video_ring = Arc::new(FramePoolRingBuffer::<16>::new(0));
        let video_notify = Arc::new(Notify::new());
        let source_ended_notify = Arc::new(Notify::new());
        let source_watch = VideoSourceWatchState::new(0);
        let audio_ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let audio_notify = Arc::new(Notify::new());
        let latest_avcc = Arc::new(Mutex::new(None));
        let avcc_generation = Arc::new(AtomicU64::new(0));
        let keyframe_requested = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let desired_bitrate_bps = Arc::new(AtomicU32::new(0));

        let start_cfg = normalized_cfg.clone();
        let start_audio_clock = Arc::clone(&clock_base);
        let start_audio_ring = Arc::clone(&audio_ring);
        let start_audio_notify = Arc::clone(&audio_notify);
        let pw_audio = tokio::task::spawn_blocking(move || {
            PipeWireAudioCapture::start_standalone(
                start_cfg,
                start_audio_clock,
                start_audio_ring,
                start_audio_notify,
                None,
                None,
            )
        })
        .await
        .map_err(|e| {
            CoreError::Capture(format!("pw-audio standalone startup task failed: {e}"))
        })??;
        if pw_audio.uses_virtual_sink() {
            pw_audio.reassert_virtual_sink();
        }

        Ok(Self {
            backend: None,
            encoder_label: "Audio Only".to_string(),
            canvas_dims: (0, 0),
            fps: 0,
            audio_only: true,
            quality_preset: AtomicU8::new(quality_preset_to_u8(StreamQualityPreset::Auto)),
            desired_bitrate_bps,
            abr_controller: Mutex::new(AdaptiveBitrateController::new(StreamQualityPreset::Auto)),
            prefer_dmabuf: false,
            audio_target: saved_audio_target,
            audio_sample_rate,
            virtual_sink_description,
            standalone_audio_config: Some(normalized_cfg),
            clock_base,
            frame_tx: None,
            video_ring,
            video_notify,
            source_ended_notify,
            source_watch,
            next_source_generation: 1,
            audio_ring,
            audio_notify,
            telemetry,
            latest_avcc,
            avcc_generation,
            keyframe_requested,
            stop_flag,
            pw_video: None,
            pw_audio: Some(pw_audio),
            encoder_thread: None,
            portal: None,
        })
    }

    /// Launches either a full video+audio capture/encode pipeline or a portal-free audio-only
    /// pipeline according to [`LinuxCastPipelineOptions`].
    pub async fn start_with_options(
        options: LinuxCastPipelineOptions,
        window_id: Option<WindowIdentifier>,
        clock_base: Arc<MonotonicClockBase>,
    ) -> Result<Self, CoreError> {
        if options.audio_only {
            let standalone_cfg = resolve_standalone_audio_config(&options)?;
            return Self::start_audio_only(standalone_cfg, clock_base).await;
        }

        let LinuxCastPipelineOptions {
            config: cfg,
            quality_preset,
            explicit_fps,
            ..
        } = options;

        let telemetry = EngineTelemetry::new();
        let wifi = WifiLinkMetrics::read_from_proc();
        telemetry.record_wifi(&wifi);
        telemetry.audio_only_mode.store(false, Ordering::Relaxed);

        let enc_cfg = resolve_encoder_config(&cfg, quality_preset, explicit_fps, &wifi);
        let initial_bitrate_bps = clamp_encoder_bitrate_bps(enc_cfg.bitrate_bps);

        let encoder = create_h264_encoder(cfg.encoder_preference, enc_cfg)?;
        let backend = encoder.backend();
        let encoder_label = encoder.driver_label();
        let canvas_dims = encoder.canvas_dimensions();
        let initial_avcc = encoder.avcc_record().map(|s| s.to_vec());
        telemetry
            .canvas_width
            .store(canvas_dims.0, Ordering::Relaxed);
        telemetry
            .canvas_height
            .store(canvas_dims.1, Ordering::Relaxed);
        telemetry
            .current_bitrate_bps
            .store(initial_bitrate_bps, Ordering::Relaxed);
        telemetry
            .target_bitrate_bps
            .store(initial_bitrate_bps, Ordering::Relaxed);
        telemetry
            .abr_congestion_level
            .store(CongestionLevel::None.as_u8(), Ordering::Relaxed);
        telemetry.abr_adjustments_count.store(0, Ordering::Relaxed);

        let token_store = cfg
            .use_restore_token
            .then(|| PortalRestoreTokenStore::for_mode(&cfg.capture_mode))
            .flatten();
        let portal =
            open_screencast_session(&cfg.capture_mode, window_id, token_store.as_ref()).await?;

        let pw_fd =
            crate::pw_video::dup_fd_cloexec(std::os::fd::AsRawFd::as_raw_fd(&portal.pipewire_fd))?;
        let pw_node_id = portal.pw_node_id;

        let initial_gen = 1u64;
        let video_ring = Arc::new(FramePoolRingBuffer::<16>::new(
            VIDEO_RING_SLOT_CAPACITY_BYTES,
        ));
        let video_notify = Arc::new(Notify::new());
        let source_ended_notify = Arc::new(Notify::new());
        let source_watch = VideoSourceWatchState::new(initial_gen);
        let audio_ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let audio_notify = Arc::new(Notify::new());
        let initial_avcc_gen = u64::from(initial_avcc.is_some());
        let latest_avcc = Arc::new(Mutex::new(initial_avcc));
        let avcc_generation = Arc::new(AtomicU64::new(initial_avcc_gen));
        let keyframe_requested = Arc::new(AtomicBool::new(true));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let desired_bitrate_bps = Arc::new(AtomicU32::new(initial_bitrate_bps));

        // Bounded 2-slot video handoff channel (pw_video waits on VPP blit sync for DMA-BUF)
        let (frame_tx, frame_rx) = mpsc::sync_channel::<CapturedVideoEnvelope>(2);

        let enc_video_ring = Arc::clone(&video_ring);
        let enc_video_notify = Arc::clone(&video_notify);
        let enc_telemetry = Arc::clone(&telemetry);
        let enc_avcc = Arc::clone(&latest_avcc);
        let enc_avcc_gen = Arc::clone(&avcc_generation);
        let enc_kf = Arc::clone(&keyframe_requested);
        let enc_stop = Arc::clone(&stop_flag);
        let enc_watch = Arc::clone(&source_watch);
        let enc_clock = Arc::clone(&clock_base);
        let enc_desired_bitrate = Arc::clone(&desired_bitrate_bps);
        let keepalive_interval = cfg.static_keepalive_interval.max(Duration::from_millis(50));

        let encoder_thread = thread::Builder::new()
            .name("throwbeam-h264-enc".to_string())
            .spawn(move || {
                run_encoder_worker(
                    encoder,
                    frame_rx,
                    enc_video_ring,
                    enc_video_notify,
                    enc_telemetry,
                    enc_avcc,
                    enc_avcc_gen,
                    enc_kf,
                    enc_stop,
                    enc_watch,
                    enc_clock,
                    keepalive_interval,
                    enc_desired_bitrate,
                    initial_bitrate_bps,
                );
            })
            .map_err(|e| CoreError::Encode(format!("failed to spawn encoder worker: {e}")))?;

        let prefer_dmabuf = backend == LinuxCodecBackend::VaApiHardware;
        let (pw_default_size, pw_fps) = match &cfg.capture_mode {
            CaptureTargetMode::VirtualExtendedDisplay {
                width,
                height,
                refresh_hz,
                ..
            } => ((*width, *height), (*refresh_hz).clamp(1, 60)),
            _ => (canvas_dims, enc_cfg.fps),
        };
        let hook_watch = Arc::clone(&source_watch);
        let start_clock = Arc::clone(&clock_base);
        let start_tx = frame_tx.clone();
        let start_eof = Arc::clone(&source_ended_notify);
        let pw_video = tokio::task::spawn_blocking(move || {
            PipeWireVideoCapture::start_for_generation(
                pw_fd,
                pw_node_id,
                pw_default_size,
                pw_fps,
                prefer_dmabuf,
                start_clock,
                start_tx,
                initial_gen,
                Some(start_eof),
                Some(Arc::new(move || {
                    let _ = hook_watch.mark_generation_ended(initial_gen);
                })),
            )
        })
        .await
        .map_err(|e| CoreError::Capture(format!("pw-video startup task failed: {e}")))??;
        let portal_tracker = pw_video.tracker();
        portal.on_external_close(move || {
            portal_tracker.signal();
        });

        let audio_sample_rate = normalize_audio_sample_rate(cfg.audio_sample_rate);
        let saved_audio_target = cfg.audio_target.clone();
        let virtual_sink_description = cfg.virtual_sink_description.clone();
        let pw_audio = match cfg.audio_target {
            Some(audio_target) => {
                let start_audio_clock = Arc::clone(&clock_base);
                let start_audio_ring = Arc::clone(&audio_ring);
                let start_audio_notify = Arc::clone(&audio_notify);
                let start_desc = virtual_sink_description.clone();
                let audio = tokio::task::spawn_blocking(move || {
                    PipeWireAudioCapture::start_with_rate(
                        audio_target,
                        start_desc,
                        audio_sample_rate,
                        start_audio_clock,
                        start_audio_ring,
                        start_audio_notify,
                        None,
                        None,
                    )
                })
                .await
                .map_err(|e| CoreError::Capture(format!("pw-audio startup task failed: {e}")))??;
                audio.reassert_virtual_sink();
                Some(audio)
            }
            None => None,
        };

        Ok(Self {
            backend: Some(backend),
            encoder_label,
            canvas_dims,
            fps: enc_cfg.fps,
            audio_only: false,
            quality_preset: AtomicU8::new(quality_preset_to_u8(quality_preset)),
            desired_bitrate_bps,
            abr_controller: Mutex::new(AdaptiveBitrateController::new(quality_preset)),
            prefer_dmabuf,
            audio_target: saved_audio_target,
            audio_sample_rate,
            virtual_sink_description,
            standalone_audio_config: None,
            clock_base,
            frame_tx: Some(frame_tx),
            video_ring,
            video_notify,
            source_ended_notify,
            source_watch,
            next_source_generation: 2,
            audio_ring,
            audio_notify,
            telemetry,
            latest_avcc,
            avcc_generation,
            keyframe_requested,
            stop_flag,
            pw_video: Some(pw_video),
            pw_audio,
            encoder_thread: Some(encoder_thread),
            portal: Some(portal),
        })
    }

    /// Returns the active Linux H.264 encoder backend (for video pipelines).
    ///
    /// For audio-only-aware callers that distinguish `None`, prefer [`Self::active_backend`].
    pub fn backend(&self) -> LinuxCodecBackend {
        self.backend
            .unwrap_or(LinuxCodecBackend::CiscoOpenH264Fallback)
    }

    /// Returns the active H.264 encoder backend, or `None` when running in audio-only mode.
    #[inline]
    pub const fn active_backend(&self) -> Option<LinuxCodecBackend> {
        self.backend
    }

    /// Returns `true` when this pipeline was started in portal-free audio-only mode.
    #[inline]
    pub const fn is_audio_only(&self) -> bool {
        self.audio_only
    }

    /// Returns a concise human-readable encoder/driver label (e.g., `"Intel iHD VA-API EncSliceLP"`,
    /// or `"Audio Only"` when running in audio-only mode).
    pub fn encoder_label(&self) -> &str {
        &self.encoder_label
    }

    pub fn canvas_dimensions(&self) -> (u32, u32) {
        self.canvas_dims
    }

    /// Returns the configured target video frame rate (`0` in audio-only mode).
    #[inline]
    pub const fn fps(&self) -> u32 {
        self.fps
    }

    /// Lock-free read of the active [`StreamQualityPreset`].
    #[inline]
    pub fn quality_preset(&self) -> StreamQualityPreset {
        quality_preset_from_u8(self.quality_preset.load(Ordering::Acquire))
    }

    /// Lock-free read of the currently applied encoder bitrate in bits per second (`0` in audio-only mode).
    #[inline]
    pub fn current_bitrate_bps(&self) -> u32 {
        self.telemetry.current_bitrate_bps.load(Ordering::Relaxed)
    }

    /// Lock-free read of the latest target encoder bitrate in bits per second (`0` in audio-only mode).
    #[inline]
    pub fn target_bitrate_bps(&self) -> u32 {
        self.telemetry.target_bitrate_bps.load(Ordering::Relaxed)
    }

    /// Exposes the shared atomic bitrate target signal read by the encoder worker thread.
    #[inline]
    pub fn desired_bitrate_handle(&self) -> &Arc<AtomicU32> {
        &self.desired_bitrate_bps
    }

    /// Returns the latest point-in-time [`AdaptiveBitrateState`] snapshot from the pipeline's
    /// closed-loop [`AdaptiveBitrateController`].
    pub fn abr_state(&self) -> AdaptiveBitrateState {
        self.abr_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state()
    }

    /// Lock-free dynamic bitrate control: signals the background encoder worker to call
    /// `encoder.update_bitrate(bitrate_bps)` mid-stream without stalling PipeWire capture or
    /// tearing down the encoder context.
    ///
    /// No-op when running in audio-only mode (`is_audio_only() == true`).
    pub fn update_bitrate(&self, bitrate_bps: u32) {
        if self.audio_only {
            return;
        }
        let clamped = clamp_encoder_bitrate_bps(bitrate_bps);
        self.telemetry
            .target_bitrate_bps
            .store(clamped, Ordering::Relaxed);
        self.desired_bitrate_bps.store(clamped, Ordering::Release);
    }

    /// Alias for [`Self::update_bitrate`] matching the ABR target-bitrate naming convention.
    #[inline]
    pub fn set_target_bitrate_bps(&self, bitrate_bps: u32) {
        self.update_bitrate(bitrate_bps);
    }

    /// Dynamically updates the active [`StreamQualityPreset`] on the closed-loop ABR controller
    /// and signals the encoder worker lock-free whenever the target bitrate changes.
    ///
    /// Returns `Some(new_bitrate_bps)` when an encoder bitrate update was queued, or `None` when
    /// unchanged or in audio-only mode.
    pub fn set_quality_preset(&self, preset: StreamQualityPreset) -> Option<u32> {
        self.quality_preset
            .store(quality_preset_to_u8(preset), Ordering::Release);
        if self.audio_only {
            return None;
        }
        let mut abr = self
            .abr_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let adjusted = abr.set_preset(preset);
        let state = abr.state();
        drop(abr);
        self.telemetry.record_abr_state(&state);
        if let Some(new_bps) = adjusted {
            self.update_bitrate(new_bps);
        }
        adjusted
    }

    /// Synchronizes the internal [`AdaptiveBitrateController`] baseline counters without emitting
    /// an adjustment (call once streaming starts after handshake).
    pub fn sync_abr_baseline(&self, now_ns: TimestampNs, sample: &AdaptiveBitrateSample) {
        if self.audio_only {
            return;
        }
        let mut abr = self
            .abr_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        abr.sync_baseline(now_ns, sample);
    }

    /// Feeds transport, latency, Wi-Fi, and send-queue telemetry into the closed-loop
    /// [`AdaptiveBitrateController`], updates lock-free [`EngineTelemetry`] counters, and signals
    /// the encoder worker whenever a new target bitrate is selected.
    ///
    /// Returns `Some(new_bitrate_bps)` if an encoder bitrate update was triggered, or `None` when
    /// holding steady or in audio-only mode.
    pub fn observe_transport_stats(
        &self,
        now_ns: TimestampNs,
        sample: &AdaptiveBitrateSample,
    ) -> Option<u32> {
        if self.audio_only {
            return None;
        }
        let mut abr = self
            .abr_controller
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let adjusted = abr.observe(now_ns, sample);
        let mut state = abr.state();
        drop(abr);
        if let Some(new_bps) = adjusted {
            self.update_bitrate(new_bps);
        } else {
            let applied = self.telemetry.current_bitrate_bps.load(Ordering::Relaxed);
            if applied != 0 {
                state.current_bitrate_bps = applied;
            }
        }
        self.telemetry.record_abr_state(&state);
        adjusted
    }

    pub fn video_ring(&self) -> &Arc<FramePoolRingBuffer<16>> {
        &self.video_ring
    }

    pub fn video_notify(&self) -> &Arc<Notify> {
        &self.video_notify
    }

    /// Notified immediately when the upstream portal stream / shared window ends on its own.
    pub fn source_ended_notify(&self) -> &Arc<Notify> {
        &self.source_ended_notify
    }

    /// Returns `true` if the active video capture source / portal session ended on its own
    /// (always `false` in audio-only mode).
    pub fn is_video_source_ended(&self) -> bool {
        if self.audio_only {
            return false;
        }
        self.source_watch.is_active_ended()
            || self
                .pw_video
                .as_ref()
                .is_some_and(PipeWireVideoCapture::is_source_ended)
    }

    pub fn audio_ring(&self) -> &Arc<ZeroCopyRingBuffer<AudioFrame, 64>> {
        &self.audio_ring
    }

    pub fn audio_notify(&self) -> &Arc<Notify> {
        &self.audio_notify
    }

    pub fn telemetry(&self) -> &Arc<EngineTelemetry> {
        &self.telemetry
    }

    pub fn latest_avcc_record(&self) -> Option<Vec<u8>> {
        self.latest_avcc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn latest_avcc_handle(&self) -> &Arc<Mutex<Option<Vec<u8>>>> {
        &self.latest_avcc
    }

    pub fn avcc_generation_handle(&self) -> &Arc<AtomicU64> {
        &self.avcc_generation
    }

    pub fn keyframe_requested_handle(&self) -> &Arc<AtomicBool> {
        &self.keyframe_requested
    }

    /// Returns the current monotonic `avcC` generation (`0` until the first `avcC` record is ready;
    /// incremented only when the SPS/PPS `avcC` bytes genuinely change).
    #[inline]
    pub fn avcc_generation(&self) -> u64 {
        self.avcc_generation.load(Ordering::Acquire)
    }

    /// Lock-free fast path returning `Some(avcc)` only when a new ISO/IEC 14496-15 `avcC`
    /// decoder configuration record has been published since `*seen_gen`.
    #[inline]
    pub fn poll_avcc_if_changed(
        avcc_generation: &AtomicU64,
        latest_avcc: &Mutex<Option<Vec<u8>>>,
        seen_gen: &mut u64,
    ) -> Option<Vec<u8>> {
        let cur = avcc_generation.load(Ordering::Acquire);
        if cur == 0 || cur == *seen_gen {
            return None;
        }
        let avcc = latest_avcc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if avcc.is_some() {
            *seen_gen = cur;
        }
        avcc
    }

    /// Lock-free fast path returning `Some(avcc)` only when a new ISO/IEC 14496-15 `avcC`
    /// decoder configuration record has been published since `*seen_gen`.
    ///
    /// Pass `seen_gen` initialized to `0`: on steady-state 60 fps frames where `avcC` has not
    /// changed, this performs a single `Acquire` atomic load with zero `Mutex` locking or cloning.
    #[inline]
    pub fn latest_avcc_if_changed(&self, seen_gen: &mut u64) -> Option<Vec<u8>> {
        Self::poll_avcc_if_changed(&self.avcc_generation, &self.latest_avcc, seen_gen)
    }

    pub fn audio_links_and_peak(&self) -> (u32, u32) {
        match self.pw_audio.as_ref() {
            Some(a) => (a.active_link_count() as u32, a.peak_level_permille()),
            None => (0, 0),
        }
    }

    /// Returns `true` when the active audio capture worker is backed by `throwbeam_virtual_sink`
    /// (`support.null-audio-sink`, which drives continuous PipeWire-clocked zero PCM on its own).
    pub fn uses_virtual_sink_audio(&self) -> bool {
        self.pw_audio
            .as_ref()
            .is_some_and(PipeWireAudioCapture::uses_virtual_sink)
    }

    /// Returns the PipeWire global `node.id` of the active virtual ThrowBeam output sink
    /// (`throwbeam_virtual_sink`), or `None` when not backed by the virtual sink or not yet bound.
    pub fn virtual_sink_node_id(&self) -> Option<u32> {
        self.pw_audio
            .as_ref()
            .and_then(PipeWireAudioCapture::virtual_sink_node_id)
    }

    /// Returns the total number of drift-free idle silence keepalive frames emitted by the active
    /// audio capture worker (`0` when silence pacing is disabled).
    pub fn audio_silence_frames_emitted(&self) -> u64 {
        self.pw_audio
            .as_ref()
            .map_or(0, PipeWireAudioCapture::silence_frames_emitted)
    }

    /// Returns `true` when standalone silence keepalive pacing is active on the audio worker.
    pub fn uses_silence_pacing(&self) -> bool {
        self.pw_audio
            .as_ref()
            .is_some_and(PipeWireAudioCapture::uses_silence_pacing)
    }

    pub fn request_keyframe(&self) {
        if !self.audio_only {
            self.keyframe_requested.store(true, Ordering::Release);
        }
    }

    /// Re-asserts virtual ThrowBeam audio sink routing across Wayland display/portal changes.
    pub fn ensure_audio_routing(&self) {
        if let Some(ref audio) = self.pw_audio {
            if audio.uses_virtual_sink() {
                audio.reassert_virtual_sink();
            }
        }
    }

    /// Flushes any stale pre-`StreamingReady` audio and video frames buffered while AirPlay 2
    /// Pair-Verify, RTSP Phases 1–3, and the `120 ms` video cipher probe were executing, and
    /// arms an immediate IDR keyframe so live streaming begins at `0 ms` ring latency.
    pub fn reset_for_streaming_start(&self) {
        let _ = self.audio_ring.drain_all();
        consume_notify_permit(&self.audio_notify);
        if !self.audio_only {
            let _ = self.video_ring.drain_all();
            consume_notify_permit(&self.video_notify);
            self.request_keyframe();
        }
        self.telemetry.ring_overruns.store(0, Ordering::Relaxed);
        self.ensure_audio_routing();
    }

    /// Returns the active PipeWire audio capture sample rate (`48,000 Hz` or `44,100 Hz`).
    #[inline]
    pub const fn audio_sample_rate(&self) -> u32 {
        self.audio_sample_rate
    }

    /// Reconfigures the PipeWire audio capture stream to `sample_rate` (`48,000 Hz` or `44,100 Hz`)
    /// if the receiver fell back from `48 kHz` to `44.1 kHz` during RTSP Phase 2 `SETUP`.
    pub async fn set_audio_sample_rate(&mut self, sample_rate: u32) -> Result<(), CoreError> {
        let normalized_sr = normalize_audio_sample_rate(sample_rate);
        if self.audio_sample_rate == normalized_sr {
            return Ok(());
        }
        if let Some(mut old_audio) = self.pw_audio.take() {
            let _ = tokio::task::spawn_blocking(move || old_audio.stop()).await;
        }
        let _ = self.audio_ring.drain_all();
        consume_notify_permit(&self.audio_notify);
        self.audio_sample_rate = normalized_sr;

        if self.audio_only {
            if let Some(ref mut standalone_cfg) = self.standalone_audio_config {
                standalone_cfg.sample_rate = normalized_sr;
                let start_cfg = standalone_cfg.clone();
                let start_clock = Arc::clone(&self.clock_base);
                let start_ring = Arc::clone(&self.audio_ring);
                let start_notify = Arc::clone(&self.audio_notify);
                let new_audio = tokio::task::spawn_blocking(move || {
                    PipeWireAudioCapture::start_standalone(
                        start_cfg,
                        start_clock,
                        start_ring,
                        start_notify,
                        None,
                        None,
                    )
                })
                .await
                .map_err(|e| {
                    CoreError::Capture(format!("pw-audio standalone rate switch task failed: {e}"))
                })??;
                if new_audio.uses_virtual_sink() {
                    new_audio.reassert_virtual_sink();
                }
                self.pw_audio = Some(new_audio);
            }
            return Ok(());
        }

        if let Some(target) = self.audio_target.clone() {
            let start_clock = Arc::clone(&self.clock_base);
            let start_ring = Arc::clone(&self.audio_ring);
            let start_notify = Arc::clone(&self.audio_notify);
            let start_desc = self.virtual_sink_description.clone();
            let new_audio = tokio::task::spawn_blocking(move || {
                PipeWireAudioCapture::start_with_rate(
                    target,
                    start_desc,
                    normalized_sr,
                    start_clock,
                    start_ring,
                    start_notify,
                    None,
                    None,
                )
            })
            .await
            .map_err(|e| CoreError::Capture(format!("pw-audio rate switch task failed: {e}")))??;
            new_audio.reassert_virtual_sink();
            self.pw_audio = Some(new_audio);
        }
        Ok(())
    }

    /// Hot-swaps the active PipeWire audio capture worker in place (System Audio, Muted, or
    /// dynamic per-app isolated capture) without interrupting video encoding or RTSP transport.
    pub fn set_audio_target(
        &mut self,
        target: Option<throwbeam_core::AudioIsolationTarget>,
    ) -> Result<(), CoreError> {
        if let Some(mut old_audio) = self.pw_audio.take() {
            old_audio.stop();
        }
        // Drain any stale frames from the previous source
        while self.audio_ring.try_pop().is_some() {}
        self.audio_target = target.clone();

        if self.audio_only {
            if let Some(audio_target) = target {
                let standalone_cfg = StandaloneAudioCaptureConfig::for_target(
                    audio_target,
                    self.virtual_sink_description.clone(),
                )
                .with_sample_rate(self.audio_sample_rate);
                let new_audio = PipeWireAudioCapture::start_standalone(
                    standalone_cfg.clone(),
                    Arc::clone(&self.clock_base),
                    Arc::clone(&self.audio_ring),
                    Arc::clone(&self.audio_notify),
                    None,
                    None,
                )?;
                if new_audio.uses_virtual_sink() {
                    new_audio.reassert_virtual_sink();
                }
                self.standalone_audio_config = Some(standalone_cfg);
                self.pw_audio = Some(new_audio);
            } else {
                self.standalone_audio_config = None;
            }
            return Ok(());
        }

        if let Some(audio_target) = target {
            let new_audio = PipeWireAudioCapture::start_with_rate(
                audio_target,
                self.virtual_sink_description.clone(),
                self.audio_sample_rate,
                Arc::clone(&self.clock_base),
                Arc::clone(&self.audio_ring),
                Arc::clone(&self.audio_notify),
                None,
                None,
            )?;
            self.pw_audio = Some(new_audio);
        }
        Ok(())
    }

    /// Hot-swaps the active Wayland ScreenCast portal + PipeWire video capture producer in place
    /// (e.g., switching from Primary Monitor -> Single Window or Virtual Extended Display 1920x1080@60)
    /// without tearing down the active RTSP/AirPlay 2 session.
    ///
    /// Opens the new portal session FIRST so if the user cancels the GNOME dialog, the existing
    /// capture stream continues uninterrupted. Returns [`CoreError::Unsupported`] when running in
    /// audio-only mode.
    pub async fn set_capture_mode(
        &mut self,
        capture_mode: CaptureTargetMode,
        use_restore_token: bool,
    ) -> Result<(), CoreError> {
        if self.audio_only {
            return Err(CoreError::Unsupported(
                "cannot switch video capture mode while pipeline is running in audio-only mode"
                    .to_string(),
            ));
        }
        // Pre-arm the PipeWire virtual-sink hotplug guard BEFORE calling `open_screencast_session`
        // because GNOME Mutter creates `Meta-0` inside `proxy.start()` before `open_pipe_wire_remote`
        // and token persistence return.
        self.ensure_audio_routing();
        let token_store = use_restore_token
            .then(|| PortalRestoreTokenStore::for_mode(&capture_mode))
            .flatten();
        let new_portal = open_screencast_session(&capture_mode, None, token_store.as_ref()).await?;
        // Re-assert audio routing immediately after `Meta-0` / portal session creation as well.
        self.ensure_audio_routing();

        let new_pw_fd = crate::pw_video::dup_fd_cloexec(std::os::fd::AsRawFd::as_raw_fd(
            &new_portal.pipewire_fd,
        ))?;
        let new_pw_node_id = new_portal.pw_node_id;

        let (pw_default_size, pw_fps) = match &capture_mode {
            CaptureTargetMode::VirtualExtendedDisplay {
                width,
                height,
                refresh_hz,
                ..
            } => ((*width, *height), (*refresh_hz).clamp(1, 60)),
            _ => (self.canvas_dims, self.fps),
        };

        let new_gen = self.next_source_generation;
        self.next_source_generation = self.next_source_generation.saturating_add(1);
        let tx = self
            .frame_tx
            .as_ref()
            .ok_or_else(|| CoreError::Capture("cast pipeline already stopped".to_string()))?
            .clone();
        let hook_watch = Arc::clone(&self.source_watch);
        let prefer_dmabuf = self.prefer_dmabuf;
        let swap_clock = Arc::clone(&self.clock_base);
        let swap_eof = Arc::clone(&self.source_ended_notify);
        // Run blocking PipeWire video stream startup off the Tokio transport task so audio/PTP
        // packets keep flowing smoothly every 8 ms without hiccuping during mode hot-swaps.
        let new_pw_video = tokio::task::spawn_blocking(move || {
            PipeWireVideoCapture::start_for_generation(
                new_pw_fd,
                new_pw_node_id,
                pw_default_size,
                pw_fps,
                prefer_dmabuf,
                swap_clock,
                tx,
                new_gen,
                Some(swap_eof),
                Some(Arc::new(move || {
                    let _ = hook_watch.mark_generation_ended(new_gen);
                })),
            )
        })
        .await
        .map_err(|e| CoreError::Capture(format!("pw-video hot-swap startup failed: {e}")))??;
        let portal_tracker = new_pw_video.tracker();
        new_portal.on_external_close(move || {
            portal_tracker.signal();
        });

        // Stop old video capture (off the async transport task) & close old portal session FIRST
        // so the retired generation can never emit a late `source_ended` signal after we reset state.
        if let Some(mut old_video) = self.pw_video.take() {
            let _ = tokio::task::spawn_blocking(move || old_video.stop()).await;
        }
        if let Some(old_portal) = self.portal.take() {
            let _ = old_portal.close().await;
        }

        // Clear any leftover `notify_one()` permit from the retired generation, then activate
        // `new_gen` and preserve immediate wakeup if the new source already ended during startup.
        consume_notify_permit(&self.source_ended_notify);
        self.source_watch.activate_generation(new_gen, false);
        if new_pw_video.is_source_ended() {
            let _ = self.source_watch.mark_generation_ended(new_gen);
            self.source_ended_notify.notify_one();
        }

        self.pw_video = Some(new_pw_video);
        self.portal = Some(new_portal);
        self.telemetry
            .canvas_width
            .store(self.canvas_dims.0, Ordering::Relaxed);
        self.telemetry
            .canvas_height
            .store(self.canvas_dims.1, Ordering::Relaxed);
        self.request_keyframe();
        self.ensure_audio_routing();
        Ok(())
    }

    /// Gracefully stops PipeWire capture, the H.264 encoder worker, and the Wayland ScreenCast portal.
    pub async fn stop(mut self) {
        self.stop_sync();
        if let Some(portal) = self.portal.take() {
            let _ = portal.close().await;
        }
    }

    fn stop_sync(&mut self) {
        if let Some(mut pw_audio) = self.pw_audio.take() {
            pw_audio.stop();
        }
        if let Some(mut pw_video) = self.pw_video.take() {
            pw_video.stop();
        }
        self.stop_flag.store(true, Ordering::Release);
        self.frame_tx.take();
        if let Some(handle) = self.encoder_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LinuxCastPipeline {
    fn drop(&mut self) {
        self.stop_sync();
    }
}

#[inline]
fn apply_pending_bitrate_update(
    encoder: &mut dyn H264VideoEncoder,
    desired_bitrate_bps: &AtomicU32,
    applied_bitrate_bps: &mut u32,
    last_attempted_bitrate_bps: &mut u32,
    telemetry: &EngineTelemetry,
) {
    let wanted = desired_bitrate_bps.load(Ordering::Acquire);
    if wanted == 0 || wanted == *applied_bitrate_bps || wanted == *last_attempted_bitrate_bps {
        return;
    }
    let clamped = clamp_encoder_bitrate_bps(wanted);
    *last_attempted_bitrate_bps = wanted;
    if clamped == *applied_bitrate_bps {
        return;
    }
    match encoder.update_bitrate(clamped) {
        Ok(()) => {
            *applied_bitrate_bps = clamped;
            telemetry
                .current_bitrate_bps
                .store(clamped, Ordering::Relaxed);
        }
        Err(e) => {
            eprintln!("[ThrowBeam][encoder] dynamic bitrate update ({clamped} bps) failed: {e}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_encoder_worker(
    mut encoder: Box<dyn H264VideoEncoder>,
    frame_rx: mpsc::Receiver<CapturedVideoEnvelope>,
    video_ring: Arc<FramePoolRingBuffer<16>>,
    video_notify: Arc<Notify>,
    telemetry: Arc<EngineTelemetry>,
    latest_avcc: Arc<Mutex<Option<Vec<u8>>>>,
    avcc_generation: Arc<AtomicU64>,
    keyframe_requested: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    source_watch: Arc<VideoSourceWatchState>,
    clock_base: Arc<MonotonicClockBase>,
    keepalive_interval: Duration,
    desired_bitrate_bps: Arc<AtomicU32>,
    initial_bitrate_bps: u32,
) {
    const MIN_POLL_SLICE: Duration = Duration::from_millis(1);
    const MAX_POLL_SLICE: Duration = Duration::from_millis(20);
    const MAX_IDR_INTERVAL: Duration = Duration::from_secs(2);

    let mut seq = 0u64;
    let mut last_encoded_generation = 0u64;
    let mut last_encoded_at = Instant::now();
    let mut last_idr_at: Option<Instant> = None;
    let mut applied_bitrate_bps = clamp_encoder_bitrate_bps(initial_bitrate_bps);
    let mut last_attempted_bitrate_bps = applied_bitrate_bps;
    let mut last_published_avcc = latest_avcc
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    while !stop_flag.load(Ordering::Acquire) {
        apply_pending_bitrate_update(
            &mut *encoder,
            &desired_bitrate_bps,
            &mut applied_bitrate_bps,
            &mut last_attempted_bitrate_bps,
            &telemetry,
        );

        let poll_slice = keepalive_interval
            .saturating_sub(last_encoded_at.elapsed())
            .clamp(MIN_POLL_SLICE, MAX_POLL_SLICE);

        match frame_rx.recv_timeout(poll_slice) {
            Ok(first_env) => {
                // Drain any newer raw frames already queued behind `first_env` in the 2-slot
                // channel so we never incur 16.67 ms of queueing lag after a GPU/network spike.
                // Dropping an *unencoded* raw capture frame BEFORE H.264 encoding never breaks
                // the VA-API P-frame reference chain, and always signals `blit_done` immediately!
                let mut chosen_env: Option<CapturedVideoEnvelope> = None;
                let mut inspect_candidate = |cand: CapturedVideoEnvelope| {
                    let active_gen = source_watch.active_generation();
                    let stale_gen = cand.source_generation != 0
                        && active_gen != 0
                        && cand.source_generation != active_gen;
                    if stale_gen || source_watch.is_active_ended() {
                        if let Some(sig) = cand.blit_done {
                            sig.notify_done();
                        }
                        return;
                    }
                    telemetry
                        .capture_frames_received
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(superseded) = chosen_env.replace(cand) {
                        if let Some(sig) = superseded.blit_done {
                            sig.notify_done();
                        }
                    }
                };

                inspect_candidate(first_env);
                while let Ok(newer_env) = frame_rx.try_recv() {
                    inspect_candidate(newer_env);
                }

                let Some(mut env) = chosen_env else {
                    continue;
                };
                if source_watch.is_active_ended() {
                    if let Some(sig) = env.blit_done.take() {
                        sig.notify_done();
                    }
                    continue;
                }

                let active_gen = source_watch.active_generation();
                let env_gen = if env.source_generation != 0 {
                    env.source_generation
                } else {
                    active_gen.max(1)
                };
                if last_encoded_generation != 0
                    && (active_gen != last_encoded_generation || env_gen != last_encoded_generation)
                {
                    last_idr_at = None;
                }
                telemetry.capture_is_dmabuf.store(
                    matches!(
                        env.frame.buffer,
                        crate::encoder::VideoInputBuffer::DmaBuf { .. }
                    ),
                    Ordering::Relaxed,
                );
                apply_pending_bitrate_update(
                    &mut *encoder,
                    &desired_bitrate_bps,
                    &mut applied_bitrate_bps,
                    &mut last_attempted_bitrate_bps,
                    &telemetry,
                );
                let idr_due_by_wall_clock =
                    last_idr_at.is_none_or(|t| t.elapsed() >= MAX_IDR_INTERVAL);
                let force_idr =
                    keyframe_requested.swap(false, Ordering::AcqRel) || idr_due_by_wall_clock;
                let t0 = Instant::now();
                let mut blit_sig = env.blit_done.take();
                let res = encoder.encode_frame_with_blit_notify(&env.frame, force_idr, &mut || {
                    if let Some(sig) = blit_sig.take() {
                        sig.notify_done();
                    }
                });

                // Guarantee `blit_done` is signaled even if an encoder did not invoke the callback
                if let Some(sig) = blit_sig.take() {
                    sig.notify_done();
                }

                match res {
                    Ok(au) => {
                        let enc_us = t0.elapsed().as_micros() as u64;
                        telemetry.record_encode_latency_us(enc_us);
                        telemetry.encoded_frames.fetch_add(1, Ordering::Relaxed);
                        last_encoded_generation = env_gen;
                        last_encoded_at = Instant::now();
                        if au.is_keyframe {
                            last_idr_at = Some(last_encoded_at);
                        }
                        publish_au(
                            au,
                            &mut seq,
                            &mut last_published_avcc,
                            &video_ring,
                            &video_notify,
                            &telemetry,
                            &latest_avcc,
                            &avcc_generation,
                            &keyframe_requested,
                        );
                    }
                    Err(e) => {
                        eprintln!("[ThrowBeam][encoder] frame encode error: {e}");
                        keyframe_requested.store(true, Ordering::Release);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                apply_pending_bitrate_update(
                    &mut *encoder,
                    &desired_bitrate_bps,
                    &mut applied_bitrate_bps,
                    &mut last_attempted_bitrate_bps,
                    &telemetry,
                );
                // Static-screen keepalive for tvOS 27.2 (24K157): when PipeWire ScreenCast drops
                // to 0 fps on static screens, re-encode the cached VASurface at 10 Hz (`100 ms`) —
                // ONLY while the active capture source is still alive and matches `last_encoded_generation`.
                if last_encoded_at.elapsed() >= keepalive_interval {
                    if !source_watch.can_repeat_for_generation(last_encoded_generation) {
                        if source_watch.active_generation() != last_encoded_generation {
                            last_idr_at = None;
                        }
                        last_encoded_at = Instant::now();
                        continue;
                    }
                    let requested_idr = keyframe_requested.swap(false, Ordering::AcqRel);
                    let idr_due_by_wall_clock =
                        last_idr_at.is_none_or(|t| t.elapsed() >= MAX_IDR_INTERVAL);
                    let force_idr = requested_idr || idr_due_by_wall_clock;
                    let pts_ns = clock_base.elapsed_ns();
                    let t0 = Instant::now();
                    match encoder.repeat_last_frame(pts_ns, force_idr) {
                        Ok(Some(au)) => {
                            let enc_us = t0.elapsed().as_micros() as u64;
                            telemetry.record_encode_latency_us(enc_us);
                            telemetry
                                .static_keepalive_frames
                                .fetch_add(1, Ordering::Relaxed);
                            telemetry.encoded_frames.fetch_add(1, Ordering::Relaxed);
                            last_encoded_at = Instant::now();
                            if au.is_keyframe {
                                last_idr_at = Some(last_encoded_at);
                            }
                            publish_au(
                                au,
                                &mut seq,
                                &mut last_published_avcc,
                                &video_ring,
                                &video_notify,
                                &telemetry,
                                &latest_avcc,
                                &avcc_generation,
                                &keyframe_requested,
                            );
                        }
                        Ok(None) => {
                            if requested_idr {
                                keyframe_requested.store(true, Ordering::Release);
                            }
                            last_encoded_at = Instant::now();
                        }
                        Err(e) => {
                            keyframe_requested.store(true, Ordering::Release);
                            eprintln!("[ThrowBeam][encoder] static keepalive repeat error: {e}");
                            last_encoded_at = Instant::now();
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // Release any trailing in-flight DMA-BUF completion signals on shutdown
    while let Ok(rem) = frame_rx.try_recv() {
        if let Some(sig) = rem.blit_done {
            sig.notify_done();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_au(
    au: crate::encoder::EncodedAccessUnit,
    seq: &mut u64,
    last_published_avcc: &mut Option<Vec<u8>>,
    video_ring: &Arc<FramePoolRingBuffer<16>>,
    video_notify: &Arc<Notify>,
    telemetry: &Arc<EngineTelemetry>,
    latest_avcc: &Arc<Mutex<Option<Vec<u8>>>>,
    avcc_generation: &Arc<AtomicU64>,
    keyframe_requested: &Arc<AtomicBool>,
) {
    telemetry.canvas_width.store(au.width, Ordering::Relaxed);
    telemetry.canvas_height.store(au.height, Ordering::Relaxed);
    if let Some(avcc) = au.avcc_record {
        if last_published_avcc.as_deref() != Some(avcc.as_slice()) {
            *last_published_avcc = Some(avcc.clone());
            let mut guard = latest_avcc.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(avcc);
            drop(guard);
            avcc_generation.fetch_add(1, Ordering::Release);
        }
    }

    let this_seq = *seq;
    *seq = seq.saturating_add(1);

    match video_ring.push_encoded_slice(
        this_seq,
        au.width,
        au.height,
        au.pts_ns,
        au.is_keyframe,
        PixelFormat::H264Avcc,
        &au.avcc_payload,
    ) {
        Ok(()) => {
            video_notify.notify_one();
        }
        Err(CoreError::InvalidArgument(msg)) => {
            telemetry.ring_overruns.fetch_add(1, Ordering::Relaxed);
            if !au.is_keyframe {
                keyframe_requested.store(true, Ordering::Release);
            }
            eprintln!("[ThrowBeam][pipeline] encoded video frame rejected by ring: {msg}");
        }
        Err(_) => {
            telemetry.ring_overruns.fetch_add(1, Ordering::Relaxed);
            keyframe_requested.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoder::{CapturedVideoFrame, EncodedAccessUnit, VideoInputBuffer};

    struct MockRepeatEncoder {
        repeats: u64,
        has_frame: bool,
    }

    impl H264VideoEncoder for MockRepeatEncoder {
        fn backend(&self) -> LinuxCodecBackend {
            LinuxCodecBackend::VaApiHardware
        }
        fn canvas_dimensions(&self) -> (u32, u32) {
            (1920, 1080)
        }
        fn avcc_record(&self) -> Option<&[u8]> {
            Some(&[1, 100, 0, 42, 0xFF, 0xE1, 0, 1, 0x67, 1, 0, 1, 0x68])
        }
        fn encode_frame(
            &mut self,
            frame: &CapturedVideoFrame,
            force_idr: bool,
        ) -> Result<EncodedAccessUnit, CoreError> {
            self.has_frame = true;
            Ok(EncodedAccessUnit {
                pts_ns: frame.pts_ns,
                width: 1920,
                height: 1080,
                is_keyframe: force_idr,
                avcc_record: Some(vec![1, 100, 0, 42]),
                avcc_payload: vec![0, 0, 0, 4, 0x65, 1, 2, 3],
            })
        }
        fn repeat_last_frame(
            &mut self,
            pts_ns: u64,
            force_idr: bool,
        ) -> Result<Option<EncodedAccessUnit>, CoreError> {
            if !self.has_frame {
                return Ok(None);
            }
            self.repeats += 1;
            Ok(Some(EncodedAccessUnit {
                pts_ns,
                width: 1920,
                height: 1080,
                is_keyframe: force_idr,
                avcc_record: None,
                avcc_payload: vec![0, 0, 0, 4, 0x41, 4, 5, 6],
            }))
        }
    }

    #[test]
    fn test_video_ring_accepts_large_high_detail_idr_without_overrun() {
        let ring = Arc::new(FramePoolRingBuffer::<16>::new(
            VIDEO_RING_SLOT_CAPACITY_BYTES,
        ));
        let notify = Arc::new(Notify::new());
        let telemetry = EngineTelemetry::new();
        let latest_avcc = Arc::new(Mutex::new(None));
        let avcc_gen = Arc::new(AtomicU64::new(0));
        let kf = Arc::new(AtomicBool::new(false));
        let mut seq = 0u64;
        let mut last_avcc = None;

        // 750 KiB dense-text IDR payload (previously rejected by 512 KiB slot capacity!)
        let large_idr = vec![0x65u8; 750 * 1024];
        publish_au(
            EncodedAccessUnit {
                pts_ns: 16_666_667,
                width: 1920,
                height: 1080,
                is_keyframe: true,
                avcc_record: None,
                avcc_payload: large_idr,
            },
            &mut seq,
            &mut last_avcc,
            &ring,
            &notify,
            &telemetry,
            &latest_avcc,
            &avcc_gen,
            &kf,
        );

        assert_eq!(telemetry.ring_overruns.load(Ordering::Relaxed), 0);
        assert!(!kf.load(Ordering::Acquire));
        assert_eq!(ring.len(), 1);

        // Oversized IDR (> 2 MiB) increments `ring_overruns` WITHOUT setting `keyframe_requested`
        // (avoiding infinite IDR dropout loop), whereas an oversized P-frame DOES set `keyframe_requested`!
        publish_au(
            EncodedAccessUnit {
                pts_ns: 33_333_334,
                width: 1920,
                height: 1080,
                is_keyframe: true,
                avcc_record: None,
                avcc_payload: vec![0x65u8; VIDEO_RING_SLOT_CAPACITY_BYTES + 64],
            },
            &mut seq,
            &mut last_avcc,
            &ring,
            &notify,
            &telemetry,
            &latest_avcc,
            &avcc_gen,
            &kf,
        );
        assert_eq!(telemetry.ring_overruns.load(Ordering::Relaxed), 1);
        assert!(
            !kf.load(Ordering::Acquire),
            "oversized IDR must not force infinite IDR retry loop"
        );

        publish_au(
            EncodedAccessUnit {
                pts_ns: 50_000_000,
                width: 1920,
                height: 1080,
                is_keyframe: false,
                avcc_record: None,
                avcc_payload: vec![0x41u8; VIDEO_RING_SLOT_CAPACITY_BYTES + 64],
            },
            &mut seq,
            &mut last_avcc,
            &ring,
            &notify,
            &telemetry,
            &latest_avcc,
            &avcc_gen,
            &kf,
        );
        assert_eq!(telemetry.ring_overruns.load(Ordering::Relaxed), 2);
        assert!(
            kf.load(Ordering::Acquire),
            "dropped oversized P-frame must request an IDR keyframe to heal DPB reference chain"
        );
    }

    #[test]
    fn test_static_screen_idle_keepalive_repeats_cached_surface() {
        let (tx, rx) = mpsc::sync_channel::<CapturedVideoEnvelope>(2);
        let ring = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let notify = Arc::new(Notify::new());
        let telemetry = EngineTelemetry::new();
        let avcc = Arc::new(Mutex::new(None));
        let avcc_gen = Arc::new(AtomicU64::new(0));
        let kf = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let watch = VideoSourceWatchState::new(1);
        let clock = Arc::new(MonotonicClockBase::now());

        let t_ring = Arc::clone(&ring);
        let t_notify = Arc::clone(&notify);
        let t_tel = Arc::clone(&telemetry);
        let t_avcc = Arc::clone(&avcc);
        let t_avcc_gen = Arc::clone(&avcc_gen);
        let t_kf = Arc::clone(&kf);
        let t_stop = Arc::clone(&stop);
        let t_watch = Arc::clone(&watch);
        let t_clock = Arc::clone(&clock);

        let worker = thread::spawn(move || {
            run_encoder_worker(
                Box::new(MockRepeatEncoder {
                    repeats: 0,
                    has_frame: false,
                }),
                rx,
                t_ring,
                t_notify,
                t_tel,
                t_avcc,
                t_avcc_gen,
                t_kf,
                t_stop,
                t_watch,
                t_clock,
                Duration::from_millis(80),
                Arc::new(AtomicU32::new(14_000_000)),
                14_000_000,
            );
        });

        // Push one captured frame, then go idle -> expect >= 1 static keepalive repeat within 250ms
        let sig = crate::pw_video::BlitCompletionSignal::new();
        tx.send(CapturedVideoEnvelope {
            frame: CapturedVideoFrame {
                sequence: 0,
                width: 1920,
                height: 1080,
                pts_ns: 0,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: vec![0; 16],
                    stride: 16,
                },
            },
            source_generation: 1,
            blit_done: Some(Arc::clone(&sig)),
        })
        .expect("send initial frame");
        sig.wait_timeout(Duration::from_secs(1));

        thread::sleep(Duration::from_millis(240));
        stop.store(true, Ordering::Release);
        drop(tx);
        worker.join().expect("join encoder worker");

        let snap = telemetry.snapshot();
        assert_eq!(snap.capture_frames_received, 1);
        assert!(snap.static_keepalive_frames >= 1);
        assert!(snap.encoded_frames >= 2);
        assert_eq!(snap.canvas_width, 1920);
        assert_eq!(snap.canvas_height, 1080);
    }

    #[test]
    fn test_ended_window_source_suppresses_static_keepalive_and_hotswap_resets_cleanly() {
        let (tx, rx) = mpsc::sync_channel::<CapturedVideoEnvelope>(2);
        let ring = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let notify = Arc::new(Notify::new());
        let telemetry = EngineTelemetry::new();
        let avcc = Arc::new(Mutex::new(None));
        let avcc_gen = Arc::new(AtomicU64::new(0));
        let kf = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let watch = VideoSourceWatchState::new(1);
        let clock = Arc::new(MonotonicClockBase::now());

        let t_ring = Arc::clone(&ring);
        let t_notify = Arc::clone(&notify);
        let t_tel = Arc::clone(&telemetry);
        let t_avcc = Arc::clone(&avcc);
        let t_avcc_gen = Arc::clone(&avcc_gen);
        let t_kf = Arc::clone(&kf);
        let t_stop = Arc::clone(&stop);
        let t_watch = Arc::clone(&watch);
        let t_clock = Arc::clone(&clock);

        let worker = thread::spawn(move || {
            run_encoder_worker(
                Box::new(MockRepeatEncoder {
                    repeats: 0,
                    has_frame: false,
                }),
                rx,
                t_ring,
                t_notify,
                t_tel,
                t_avcc,
                t_avcc_gen,
                t_kf,
                t_stop,
                t_watch,
                t_clock,
                Duration::from_millis(50),
                Arc::new(AtomicU32::new(14_000_000)),
                14_000_000,
            );
        });

        // 1. SingleWindow (generation 1) delivers a frame and emits static keepalive while open
        let sig1 = crate::pw_video::BlitCompletionSignal::new();
        tx.send(CapturedVideoEnvelope {
            frame: CapturedVideoFrame {
                sequence: 0,
                width: 1137,
                height: 843,
                pts_ns: 1_000,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: vec![0; 16],
                    stride: 16,
                },
            },
            source_generation: 1,
            blit_done: Some(Arc::clone(&sig1)),
        })
        .expect("send window frame");
        sig1.wait_timeout(Duration::from_secs(1));
        thread::sleep(Duration::from_millis(140));

        // Drain ring to inspect keyframes cleanly later
        let mut saw_initial_idr = false;
        while let Some(is_kf) = ring.pop_with_slice(|desc, _| desc.is_keyframe) {
            if is_kf {
                saw_initial_idr = true;
            }
        }
        assert!(saw_initial_idr, "initial SingleWindow frame must be IDR");

        // 2. Shared window closes (`mark_generation_ended(1)`): static-screen keepalive MUST stop
        //    immediately and MUST NOT consume a pending keyframe request!
        assert!(watch.mark_generation_ended(1));
        assert!(!watch.can_repeat_for_generation(1));
        kf.store(true, Ordering::Release);
        let keepalives_at_close = telemetry.snapshot().static_keepalive_frames;

        thread::sleep(Duration::from_millis(180));
        assert_eq!(
            telemetry.snapshot().static_keepalive_frames,
            keepalives_at_close,
            "closed window source must never repeat stale cached VASurface frames"
        );
        assert!(
            kf.load(Ordering::Acquire),
            "closed window source must not consume pending keyframe_requested"
        );

        // 3. Hot-swap to PrimaryMonitor (`activate_generation(2, false)`):
        //    - stale straggler frame from generation 1 is dropped (blit_done still notified!)
        //    - static repeat stays suppressed until generation 2's first real frame arrives
        watch.activate_generation(2, false);
        assert!(!watch.is_active_ended());
        assert!(!watch.mark_generation_ended(1)); // retired gen 1 can never mark gen 2 ended!

        let stale_sig = crate::pw_video::BlitCompletionSignal::new();
        tx.send(CapturedVideoEnvelope {
            frame: CapturedVideoFrame {
                sequence: 1,
                width: 1137,
                height: 843,
                pts_ns: 2_000,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: vec![0; 16],
                    stride: 16,
                },
            },
            source_generation: 1,
            blit_done: Some(Arc::clone(&stale_sig)),
        })
        .expect("send stale gen 1 frame");
        stale_sig.wait_timeout(Duration::from_secs(1));

        thread::sleep(Duration::from_millis(130));
        assert_eq!(
            telemetry.snapshot().capture_frames_received,
            1,
            "stale gen 1 frame must be discarded after switching to gen 2"
        );
        assert_eq!(
            telemetry.snapshot().static_keepalive_frames,
            keepalives_at_close,
            "must not repeat gen 1 surface before gen 2 delivers its first frame"
        );
        assert!(kf.load(Ordering::Acquire));

        // 4. First PrimaryMonitor frame (generation 2) arrives -> encoded as immediate IDR, and
        //    static keepalive resumes cleanly for generation 2!
        let sig2 = crate::pw_video::BlitCompletionSignal::new();
        tx.send(CapturedVideoEnvelope {
            frame: CapturedVideoFrame {
                sequence: 0,
                width: 1920,
                height: 1080,
                pts_ns: 3_000,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: vec![0; 16],
                    stride: 16,
                },
            },
            source_generation: 2,
            blit_done: Some(Arc::clone(&sig2)),
        })
        .expect("send gen 2 monitor frame");
        sig2.wait_timeout(Duration::from_secs(1));

        thread::sleep(Duration::from_millis(140));
        stop.store(true, Ordering::Release);
        drop(tx);
        worker.join().expect("join encoder worker");

        let first_gen2_is_idr = ring
            .pop_with_slice(|desc, _| desc.is_keyframe)
            .expect("gen 2 frame in ring");
        assert!(
            first_gen2_is_idr,
            "first frame after SingleWindow -> PrimaryMonitor fallback must be an IDR keyframe"
        );
        assert!(
            telemetry.snapshot().static_keepalive_frames > keepalives_at_close,
            "static keepalive must resume once PrimaryMonitor (gen 2) has delivered its first frame"
        );
    }

    #[tokio::test]
    async fn test_consume_notify_permit_clears_stale_source_ended_wakeup() {
        let notify = Notify::new();
        notify.notify_one();
        consume_notify_permit(&notify);

        let res = tokio::time::timeout(Duration::from_millis(20), notify.notified()).await;
        assert!(
            res.is_err(),
            "consume_notify_permit must drain stale notify_one permit before activating new source"
        );
    }

    #[test]
    fn test_superseded_queued_raw_frame_notifies_blit_immediately_and_encodes_only_newest() {
        let (tx, rx) = mpsc::sync_channel::<CapturedVideoEnvelope>(2);
        let ring = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let notify = Arc::new(Notify::new());
        let telemetry = EngineTelemetry::new();
        let avcc = Arc::new(Mutex::new(Some(vec![1, 100, 0, 42])));
        let avcc_gen = Arc::new(AtomicU64::new(1));
        let kf = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let watch = VideoSourceWatchState::new(1);
        let clock = Arc::new(MonotonicClockBase::now());

        // Pre-fill BOTH slots in `sync_channel(2)` BEFORE spawning the encoder worker
        let sig_old = crate::pw_video::BlitCompletionSignal::new();
        let sig_new = crate::pw_video::BlitCompletionSignal::new();

        tx.send(CapturedVideoEnvelope {
            frame: CapturedVideoFrame {
                sequence: 0,
                width: 1920,
                height: 1080,
                pts_ns: 10_000_000,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: vec![0; 16],
                    stride: 16,
                },
            },
            source_generation: 1,
            blit_done: Some(Arc::clone(&sig_old)),
        })
        .expect("queue older raw frame");

        tx.send(CapturedVideoEnvelope {
            frame: CapturedVideoFrame {
                sequence: 1,
                width: 1920,
                height: 1080,
                pts_ns: 26_666_667,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: vec![0; 16],
                    stride: 16,
                },
            },
            source_generation: 1,
            blit_done: Some(Arc::clone(&sig_new)),
        })
        .expect("queue newer raw frame");

        let t_ring = Arc::clone(&ring);
        let t_notify = Arc::clone(&notify);
        let t_tel = Arc::clone(&telemetry);
        let t_avcc = Arc::clone(&avcc);
        let t_avcc_gen = Arc::clone(&avcc_gen);
        let t_kf = Arc::clone(&kf);
        let t_stop = Arc::clone(&stop);
        let t_watch = Arc::clone(&watch);
        let t_clock = Arc::clone(&clock);

        let worker = thread::spawn(move || {
            run_encoder_worker(
                Box::new(MockRepeatEncoder {
                    repeats: 0,
                    has_frame: false,
                }),
                rx,
                t_ring,
                t_notify,
                t_tel,
                t_avcc,
                t_avcc_gen,
                t_kf,
                t_stop,
                t_watch,
                t_clock,
                Duration::from_secs(10),
                Arc::new(AtomicU32::new(14_000_000)),
                14_000_000,
            );
        });

        sig_old.wait_timeout(Duration::from_secs(1));
        sig_new.wait_timeout(Duration::from_secs(1));

        stop.store(true, Ordering::Release);
        drop(tx);
        worker.join().expect("join encoder worker");

        let snap = telemetry.snapshot();
        assert_eq!(snap.capture_frames_received, 2);
        assert_eq!(
            snap.encoded_frames, 1,
            "superseded raw capture frame must be skipped before H.264 encode"
        );
        // Unchanged avcC record must NOT bump avcc_generation!
        assert_eq!(avcc_gen.load(Ordering::Acquire), 1);

        let (pts, is_kf) = ring
            .pop_with_slice(|desc, _| (desc.pts_ns, desc.is_keyframe))
            .expect("single encoded newest frame");
        assert_eq!(pts, 26_666_667);
        assert!(
            is_kf,
            "pending keyframe request must be preserved for the non-superseded frame"
        );
        assert!(ring.pop_with_slice(|_, _| ()).is_none());
    }

    #[test]
    fn test_publish_au_increments_avcc_generation_only_when_record_changes() {
        let ring = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let notify = Arc::new(Notify::new());
        let telemetry = EngineTelemetry::new();
        let latest_avcc = Arc::new(Mutex::new(None));
        let avcc_gen = Arc::new(AtomicU64::new(0));
        let kf = Arc::new(AtomicBool::new(false));
        let mut seq = 0u64;
        let mut last_pub = None;

        // First IDR publishes avcC -> generation 0 -> 1
        publish_au(
            EncodedAccessUnit {
                pts_ns: 0,
                width: 1920,
                height: 1080,
                is_keyframe: true,
                avcc_record: Some(vec![1, 100, 0, 42]),
                avcc_payload: vec![0, 0, 0, 2, 0x65, 0x88],
            },
            &mut seq,
            &mut last_pub,
            &ring,
            &notify,
            &telemetry,
            &latest_avcc,
            &avcc_gen,
            &kf,
        );
        assert_eq!(avcc_gen.load(Ordering::Acquire), 1);

        // Subsequent IDR with identical avcC -> generation stays 1 (no redundant lock/update)
        publish_au(
            EncodedAccessUnit {
                pts_ns: 2_000_000_000,
                width: 1920,
                height: 1080,
                is_keyframe: true,
                avcc_record: Some(vec![1, 100, 0, 42]),
                avcc_payload: vec![0, 0, 0, 2, 0x65, 0x88],
            },
            &mut seq,
            &mut last_pub,
            &ring,
            &notify,
            &telemetry,
            &latest_avcc,
            &avcc_gen,
            &kf,
        );
        assert_eq!(avcc_gen.load(Ordering::Acquire), 1);

        // Changed SPS/PPS avcC -> generation 1 -> 2
        publish_au(
            EncodedAccessUnit {
                pts_ns: 4_000_000_000,
                width: 1280,
                height: 720,
                is_keyframe: true,
                avcc_record: Some(vec![1, 100, 0, 31]),
                avcc_payload: vec![0, 0, 0, 2, 0x65, 0x88],
            },
            &mut seq,
            &mut last_pub,
            &ring,
            &notify,
            &telemetry,
            &latest_avcc,
            &avcc_gen,
            &kf,
        );
        assert_eq!(avcc_gen.load(Ordering::Acquire), 2);
        assert_eq!(
            latest_avcc.lock().expect("lock").as_deref(),
            Some(&[1u8, 100, 0, 31][..])
        );
    }

    #[test]
    fn test_low_vfr_4hz_wall_clock_2s_idr_cadence_and_100ms_static_keepalive() {
        let def_cfg = LinuxCastPipelineConfig::default();
        assert_eq!(
            def_cfg.static_keepalive_interval,
            Duration::from_millis(100),
            "default static_keepalive_interval must be 100 ms (10 Hz)"
        );

        let (tx, rx) = mpsc::sync_channel::<CapturedVideoEnvelope>(2);
        let ring = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let notify = Arc::new(Notify::new());
        let telemetry = EngineTelemetry::new();
        let avcc = Arc::new(Mutex::new(None));
        let avcc_gen = Arc::new(AtomicU64::new(0));
        // Start with `keyframe_requested = false` to prove `last_idr_at.is_none()` ALSO forces initial IDR!
        let kf = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let watch = VideoSourceWatchState::new(1);
        let clock = Arc::new(MonotonicClockBase::now());

        let t_ring = Arc::clone(&ring);
        let t_notify = Arc::clone(&notify);
        let t_tel = Arc::clone(&telemetry);
        let t_avcc = Arc::clone(&avcc);
        let t_avcc_gen = Arc::clone(&avcc_gen);
        let t_kf = Arc::clone(&kf);
        let t_stop = Arc::clone(&stop);
        let t_watch = Arc::clone(&watch);
        let t_clock = Arc::clone(&clock);

        let worker = thread::spawn(move || {
            run_encoder_worker(
                Box::new(MockRepeatEncoder {
                    repeats: 0,
                    has_frame: false,
                }),
                rx,
                t_ring,
                t_notify,
                t_tel,
                t_avcc,
                t_avcc_gen,
                t_kf,
                t_stop,
                t_watch,
                t_clock,
                def_cfg.static_keepalive_interval,
                Arc::new(AtomicU32::new(14_000_000)),
                14_000_000,
            );
        });

        // 1. Feed 4.0 Hz live frames (`250 ms` apart, simulating static webpage + `--inspector`
        //    with zero explicit `keyframe_requested` signals) for ~2.25 s (10 frames: `t = 0.00..2.25 s`).
        //    Previously, `GOP = 120` frames waited `120 / 4 Hz = 30.0 s` before emitting IDR #2!
        //    With `MAX_IDR_INTERVAL = 2.0 s`, IDR #2 MUST fire by `<= 2.1 s` of wall-clock time!
        let start = Instant::now();
        let mut idr_wall_times = Vec::new();
        for i in 0..10u64 {
            if i > 0 {
                let target = Duration::from_millis(i * 250);
                let now_el = start.elapsed();
                if target > now_el {
                    thread::sleep(target - now_el);
                }
            }
            let sig = crate::pw_video::BlitCompletionSignal::new();
            tx.send(CapturedVideoEnvelope {
                frame: CapturedVideoFrame {
                    sequence: i,
                    width: 1920,
                    height: 1080,
                    pts_ns: clock.elapsed_ns(),
                    pixel_format: PixelFormat::Bgra8888,
                    buffer: VideoInputBuffer::SystemMemory {
                        data: vec![0; 16],
                        stride: 16,
                    },
                },
                source_generation: 1,
                blit_done: Some(Arc::clone(&sig)),
            })
            .expect("send 4Hz VFR frame");
            sig.wait_timeout(Duration::from_secs(1));
            thread::sleep(Duration::from_millis(10));
            while let Some(is_kf) = ring.pop_with_slice(|desc, _| desc.is_keyframe) {
                if is_kf {
                    idr_wall_times.push(start.elapsed());
                }
            }
        }

        assert!(
            idr_wall_times.len() >= 2,
            "4 Hz VFR stream must emit >= 2 IDR keyframes within 2.25 s (got {} at {:?})",
            idr_wall_times.len(),
            idr_wall_times
        );
        let idr_gap = idr_wall_times[1].saturating_sub(idr_wall_times[0]);
        assert!(
            idr_gap >= Duration::from_millis(1950) && idr_gap <= Duration::from_millis(2350),
            "wall-clock IDR interval at 4 Hz must be ~2.0 s (<= 2.1 s + scheduling), got {idr_gap:?}"
        );

        // 2. Now stop sending capture frames for 550 ms -> verify `100 ms` (`10 Hz`) static keepalive
        //    emits >= 4 static repeat frames!
        let pre_keepalive = telemetry.snapshot().static_keepalive_frames;
        thread::sleep(Duration::from_millis(550));
        while ring.pop_with_slice(|_, _| ()).is_some() {}
        let post_keepalive = telemetry.snapshot().static_keepalive_frames;
        let delta_keepalives = post_keepalive.saturating_sub(pre_keepalive);
        assert!(
            delta_keepalives >= 4,
            "expected >= 4 static keepalive repeats over 550 ms at 100 ms (10 Hz), got {delta_keepalives}"
        );

        stop.store(true, Ordering::Release);
        drop(tx);
        worker.join().expect("join encoder worker");
    }

    struct MockBitrateTrackingEncoder {
        applied_updates: Arc<Mutex<Vec<u32>>>,
        reject_bps: Option<u32>,
    }

    impl H264VideoEncoder for MockBitrateTrackingEncoder {
        fn backend(&self) -> LinuxCodecBackend {
            LinuxCodecBackend::VaApiHardware
        }
        fn canvas_dimensions(&self) -> (u32, u32) {
            (1920, 1080)
        }
        fn avcc_record(&self) -> Option<&[u8]> {
            Some(&[1, 100, 0, 42])
        }
        fn update_bitrate(&mut self, bitrate_bps: u32) -> Result<(), CoreError> {
            if self.reject_bps == Some(bitrate_bps) {
                return Err(CoreError::Encode("simulated bitrate reject".to_string()));
            }
            self.applied_updates
                .lock()
                .expect("lock updates")
                .push(bitrate_bps);
            Ok(())
        }
        fn encode_frame(
            &mut self,
            frame: &CapturedVideoFrame,
            force_idr: bool,
        ) -> Result<EncodedAccessUnit, CoreError> {
            Ok(EncodedAccessUnit {
                pts_ns: frame.pts_ns,
                width: 1920,
                height: 1080,
                is_keyframe: force_idr,
                avcc_record: Some(vec![1, 100, 0, 42]),
                avcc_payload: vec![0, 0, 0, 4, 0x65, 1, 2, 3],
            })
        }
        fn repeat_last_frame(
            &mut self,
            _pts_ns: u64,
            _force_idr: bool,
        ) -> Result<Option<EncodedAccessUnit>, CoreError> {
            Ok(None)
        }
    }

    #[test]
    fn test_engine_telemetry_abr_and_audio_only_snapshot() {
        let telemetry = EngineTelemetry::new();
        let state = AdaptiveBitrateState {
            current_bitrate_bps: 6_400_000,
            target_bitrate_bps: 5_200_000,
            preset: StreamQualityPreset::Auto,
            congestion_level: CongestionLevel::Moderate,
            adjustments_count: 3,
        };
        telemetry.record_abr_state(&state);
        telemetry.audio_only_mode.store(true, Ordering::Relaxed);

        let snap = telemetry.snapshot();
        assert_eq!(snap.current_bitrate_bps, 6_400_000);
        assert_eq!(snap.target_bitrate_bps, 5_200_000);
        assert_eq!(snap.abr_congestion_level, CongestionLevel::Moderate.as_u8());
        assert_eq!(snap.congestion_level(), CongestionLevel::Moderate);
        assert_eq!(snap.abr_adjustments_count, 3);
        assert!(snap.audio_only_mode);

        // Default snapshot initializes all new ABR & audio-only fields cleanly
        let def_snap = EngineTelemetrySnapshot::default();
        assert_eq!(def_snap.current_bitrate_bps, 0);
        assert_eq!(def_snap.target_bitrate_bps, 0);
        assert_eq!(def_snap.abr_congestion_level, 0);
        assert_eq!(def_snap.congestion_level(), CongestionLevel::None);
        assert_eq!(def_snap.abr_adjustments_count, 0);
        assert!(!def_snap.audio_only_mode);
    }

    #[test]
    fn test_encoder_worker_dynamic_bitrate_update_propagation() {
        let (tx, rx) = mpsc::sync_channel::<CapturedVideoEnvelope>(2);
        let ring = Arc::new(FramePoolRingBuffer::<16>::new(4096));
        let notify = Arc::new(Notify::new());
        let telemetry = EngineTelemetry::new();
        telemetry
            .current_bitrate_bps
            .store(14_000_000, Ordering::Relaxed);
        telemetry
            .target_bitrate_bps
            .store(14_000_000, Ordering::Relaxed);
        let avcc = Arc::new(Mutex::new(None));
        let avcc_gen = Arc::new(AtomicU64::new(0));
        let kf = Arc::new(AtomicBool::new(true));
        let stop = Arc::new(AtomicBool::new(false));
        let watch = VideoSourceWatchState::new(1);
        let clock = Arc::new(MonotonicClockBase::now());
        let desired_bitrate = Arc::new(AtomicU32::new(14_000_000));
        let applied_updates = Arc::new(Mutex::new(Vec::new()));

        let t_ring = Arc::clone(&ring);
        let t_notify = Arc::clone(&notify);
        let t_tel = Arc::clone(&telemetry);
        let t_avcc = Arc::clone(&avcc);
        let t_avcc_gen = Arc::clone(&avcc_gen);
        let t_kf = Arc::clone(&kf);
        let t_stop = Arc::clone(&stop);
        let t_watch = Arc::clone(&watch);
        let t_clock = Arc::clone(&clock);
        let t_desired = Arc::clone(&desired_bitrate);
        let t_updates = Arc::clone(&applied_updates);

        let worker = thread::spawn(move || {
            run_encoder_worker(
                Box::new(MockBitrateTrackingEncoder {
                    applied_updates: t_updates,
                    reject_bps: Some(3_333_333),
                }),
                rx,
                t_ring,
                t_notify,
                t_tel,
                t_avcc,
                t_avcc_gen,
                t_kf,
                t_stop,
                t_watch,
                t_clock,
                Duration::from_millis(100),
                t_desired,
                14_000_000,
            );
        });

        // 1. Update bitrate while idle (no video frame arriving) -> applied within <= 60 ms
        desired_bitrate.store(9_000_000, Ordering::Release);
        thread::sleep(Duration::from_millis(60));
        assert_eq!(telemetry.snapshot().current_bitrate_bps, 9_000_000);

        // 2. Update bitrate immediately before sending a live video frame -> applied before encode
        desired_bitrate.store(5_500_000, Ordering::Release);
        let sig = crate::pw_video::BlitCompletionSignal::new();
        tx.send(CapturedVideoEnvelope {
            frame: CapturedVideoFrame {
                sequence: 0,
                width: 1920,
                height: 1080,
                pts_ns: 16_666_667,
                pixel_format: PixelFormat::Bgra8888,
                buffer: VideoInputBuffer::SystemMemory {
                    data: vec![0; 16],
                    stride: 16,
                },
            },
            source_generation: 1,
            blit_done: Some(Arc::clone(&sig)),
        })
        .expect("send frame after bitrate update");
        sig.wait_timeout(Duration::from_secs(1));
        assert_eq!(telemetry.snapshot().current_bitrate_bps, 5_500_000);

        // 3. Rejected bitrate preserves previously applied bitrate and does not spam retries
        desired_bitrate.store(3_333_333, Ordering::Release);
        thread::sleep(Duration::from_millis(50));
        assert_eq!(telemetry.snapshot().current_bitrate_bps, 5_500_000);

        // 4. Subsequent valid update recovers cleanly
        desired_bitrate.store(7_500_000, Ordering::Release);
        thread::sleep(Duration::from_millis(60));
        assert_eq!(telemetry.snapshot().current_bitrate_bps, 7_500_000);

        stop.store(true, Ordering::Release);
        drop(tx);
        worker.join().expect("join encoder worker");

        let recorded = applied_updates.lock().expect("lock recorded updates");
        assert_eq!(*recorded, vec![9_000_000, 5_500_000, 7_500_000]);
    }

    #[test]
    fn test_resolve_encoder_config_quality_presets_and_wifi_heuristics() {
        let strong_wifi = WifiLinkMetrics {
            has_wifi: true,
            interface: "wlan0".to_string(),
            link_quality: 64,
            signal_dbm: -46,
        };
        let weak_wifi = WifiLinkMetrics {
            has_wifi: true,
            interface: "wlan0".to_string(),
            link_quality: 28,
            signal_dbm: -74,
        };

        let base_cfg = LinuxCastPipelineConfig::default();

        // Auto on strong Wi-Fi -> 1080p60 @ 14 Mbps
        let auto_strong =
            resolve_encoder_config(&base_cfg, StreamQualityPreset::Auto, false, &strong_wifi);
        assert_eq!(auto_strong.width, 1920);
        assert_eq!(auto_strong.height, 1080);
        assert_eq!(auto_strong.fps, 60);
        assert_eq!(auto_strong.bitrate_bps, 14_000_000);
        assert_eq!(auto_strong.gop_size, 120);

        // Auto on weak Wi-Fi -> 720p60 @ 7.5 Mbps
        let auto_weak =
            resolve_encoder_config(&base_cfg, StreamQualityPreset::Auto, false, &weak_wifi);
        assert_eq!(auto_weak.width, 1280);
        assert_eq!(auto_weak.height, 720);
        assert_eq!(auto_weak.fps, 60);
        assert_eq!(auto_weak.bitrate_bps, 7_500_000);

        // Explicit 1080p60 overrides weak Wi-Fi heuristic
        let fhd60 =
            resolve_encoder_config(&base_cfg, StreamQualityPreset::FullHd60, false, &weak_wifi);
        assert_eq!(
            fhd60,
            EncoderConfig::from_quality_preset(StreamQualityPreset::FullHd60)
        );

        // Explicit 1080p30 sets 30 fps / 8 Mbps / GOP 60 unless explicit_fps overrides it
        let fhd30 = resolve_encoder_config(
            &base_cfg,
            StreamQualityPreset::FullHd30,
            false,
            &strong_wifi,
        );
        assert_eq!(
            fhd30,
            EncoderConfig::from_quality_preset(StreamQualityPreset::FullHd30)
        );
        let mut custom_fps_cfg = base_cfg.clone();
        custom_fps_cfg.fps = 24;
        let fhd30_custom_fps = resolve_encoder_config(
            &custom_fps_cfg,
            StreamQualityPreset::FullHd30,
            true,
            &strong_wifi,
        );
        assert_eq!(fhd30_custom_fps.fps, 24);
        assert_eq!(fhd30_custom_fps.gop_size, 48);
        assert_eq!(fhd30_custom_fps.bitrate_bps, 8_000_000);

        // Explicit 720p60 sets 1280x720 @ 60 fps / 7.5 Mbps even on strong Wi-Fi
        let hd60 =
            resolve_encoder_config(&base_cfg, StreamQualityPreset::Hd60, false, &strong_wifi);
        assert_eq!(
            hd60,
            EncoderConfig::from_quality_preset(StreamQualityPreset::Hd60)
        );

        // VirtualExtendedDisplay overrides canvas dimensions cleanly
        let mut virt_cfg = base_cfg;
        virt_cfg.capture_mode = CaptureTargetMode::VirtualExtendedDisplay {
            name: "ThrowBeam-Virtual-1".to_string(),
            width: 1920,
            height: 1080,
            refresh_hz: 60,
        };
        let virt_enc =
            resolve_encoder_config(&virt_cfg, StreamQualityPreset::Auto, false, &weak_wifi);
        assert_eq!(virt_enc.width, 1920);
        assert_eq!(virt_enc.height, 1080);
        assert_eq!(virt_enc.bitrate_bps, 14_000_000);
    }

    #[tokio::test]
    async fn test_audio_only_pipeline_config_invariants() {
        // 1. Explicit standalone audio config preserves source, rate normalization, and silence pacing
        let standalone = StandaloneAudioCaptureConfig::default_sink_monitor().with_alac_44k1();
        let opts = LinuxCastPipelineOptions::audio_only(standalone.clone());
        assert!(opts.audio_only);
        assert_eq!(opts.config.audio_sample_rate, 44_100);
        let resolved = resolve_standalone_audio_config(&opts).expect("resolve standalone cfg");
        assert_eq!(resolved, standalone);
        assert!(!resolved.uses_virtual_sink());
        assert!(resolved.silence_pacing.enabled);

        // 2. Derived from LinuxCastPipelineConfig when standalone_audio_config is None:
        //    SystemMix defaults to VirtualSink (`manage_default_sink = true`, zero silence-pacer contention)
        let base = LinuxCastPipelineConfig {
            audio_target: Some(AudioIsolationTarget::SystemMix {
                mute_local_speakers: true,
            }),
            audio_sample_rate: 48_000,
            virtual_sink_description: Some("ThrowBeam (HomePod)".to_string()),
            ..LinuxCastPipelineConfig::default()
        };
        let derived_opts = LinuxCastPipelineOptions::from_config(base).set_audio_only(true);
        let derived = resolve_standalone_audio_config(&derived_opts).expect("derive standalone");
        assert!(derived.uses_virtual_sink());
        assert!(derived.manage_default_sink);
        assert_eq!(derived.sample_rate, 48_000);
        assert!(!derived.silence_pacing.enabled);
        assert_eq!(
            derived.source,
            AudioCaptureSource::VirtualSink {
                description: Some("ThrowBeam (HomePod)".to_string()),
            }
        );

        // 2b. Default LinuxCastPipelineConfig (SystemMix mute=false) in audio-only mode ALSO
        //     defaults to VirtualSink (`manage_default_sink = true`) and audio_only_virtual_sink matches!
        let default_audio_only =
            LinuxCastPipelineOptions::from_config(LinuxCastPipelineConfig::default())
                .set_audio_only(true);
        let derived_default =
            resolve_standalone_audio_config(&default_audio_only).expect("derive default vsink");
        assert!(derived_default.uses_virtual_sink());
        assert!(derived_default.manage_default_sink);
        assert!(!derived_default.silence_pacing.enabled);
        assert_eq!(
            derived_default.source,
            AudioCaptureSource::VirtualSink {
                description: Some("ThrowBeam".to_string()),
            }
        );

        let helper_opts = LinuxCastPipelineOptions::audio_only_virtual_sink(
            Some("ThrowBeam (Living Room)".into()),
            44_100,
        );
        let helper_resolved =
            resolve_standalone_audio_config(&helper_opts).expect("resolve helper vsink");
        assert!(helper_resolved.uses_virtual_sink());
        assert!(helper_resolved.manage_default_sink);
        assert!(!helper_resolved.silence_pacing.enabled);
        assert_eq!(helper_resolved.sample_rate, 44_100);
        assert_eq!(
            helper_resolved.source,
            AudioCaptureSource::VirtualSink {
                description: Some("ThrowBeam (Living Room)".to_string()),
            }
        );

        // 3. Missing audio_target in audio-only mode fails fast BEFORE touching portal or PipeWire!
        let muted_cfg = LinuxCastPipelineConfig {
            audio_target: None,
            ..LinuxCastPipelineConfig::default()
        };
        let bad_opts = LinuxCastPipelineOptions::from_config(muted_cfg).set_audio_only(true);
        let clock = Arc::new(MonotonicClockBase::now());
        let err = LinuxCastPipeline::start_with_options(bad_opts, None, clock)
            .await
            .err()
            .expect("audio-only pipeline without audio target must fail");
        assert!(matches!(err, CoreError::InvalidArgument(_)));
    }

    #[test]
    fn test_pipeline_closed_loop_abr_and_audio_only_guards() {
        let telemetry = EngineTelemetry::new();
        telemetry
            .current_bitrate_bps
            .store(14_000_000, Ordering::Relaxed);
        telemetry
            .target_bitrate_bps
            .store(14_000_000, Ordering::Relaxed);

        let desired = Arc::new(AtomicU32::new(14_000_000));
        let pipeline = LinuxCastPipeline {
            backend: Some(LinuxCodecBackend::VaApiHardware),
            encoder_label: "Mock VA-API".to_string(),
            canvas_dims: (1920, 1080),
            fps: 60,
            audio_only: false,
            quality_preset: AtomicU8::new(quality_preset_to_u8(StreamQualityPreset::Auto)),
            desired_bitrate_bps: Arc::clone(&desired),
            abr_controller: Mutex::new(AdaptiveBitrateController::new(StreamQualityPreset::Auto)),
            prefer_dmabuf: true,
            audio_target: None,
            audio_sample_rate: 48_000,
            virtual_sink_description: None,
            standalone_audio_config: None,
            clock_base: Arc::new(MonotonicClockBase::now()),
            frame_tx: None,
            video_ring: Arc::new(FramePoolRingBuffer::<16>::new(0)),
            video_notify: Arc::new(Notify::new()),
            source_ended_notify: Arc::new(Notify::new()),
            source_watch: VideoSourceWatchState::new(1),
            next_source_generation: 2,
            audio_ring: Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new()),
            audio_notify: Arc::new(Notify::new()),
            telemetry: Arc::clone(&telemetry),
            latest_avcc: Arc::new(Mutex::new(None)),
            avcc_generation: Arc::new(AtomicU64::new(0)),
            keyframe_requested: Arc::new(AtomicBool::new(false)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            pw_video: None,
            pw_audio: None,
            encoder_thread: None,
            portal: None,
        };

        // 1. Live preset switch Auto -> Hd60 lowers desired bitrate to 7.5 Mbps lock-free
        assert_eq!(pipeline.quality_preset(), StreamQualityPreset::Auto);
        let preset_bps = pipeline.set_quality_preset(StreamQualityPreset::Hd60);
        assert_eq!(preset_bps, Some(7_500_000));
        assert_eq!(pipeline.quality_preset(), StreamQualityPreset::Hd60);
        assert_eq!(desired.load(Ordering::Acquire), 7_500_000);
        assert_eq!(telemetry.snapshot().target_bitrate_bps, 7_500_000);

        // 2. Severe congestion sample triggers ABR multiplicative step-down & updates telemetry
        let severe_sample = AdaptiveBitrateSample {
            transport: throwbeam_core::SinkTransportStats {
                video_frames_sent: 120,
                audio_packets_sent: 200,
                audio_nacks_received: 20,
                audio_retransmits_sent: 20,
                avg_write_latency_us: 140_000,
                ..Default::default()
            },
            rtt_us: Some(140_000),
            wifi_signal_dbm: Some(-78),
            wifi_link_quality: Some(20),
            dropped_video_frames: 4,
            send_queue_depth: 12,
            send_queue_capacity: 15,
        };
        let reduced = pipeline.observe_transport_stats(3_000_000_000, &severe_sample);
        let reduced_bps = reduced.expect("severe congestion triggers ABR step-down");
        assert!(reduced_bps < 7_500_000);
        assert!(reduced_bps >= StreamQualityPreset::Hd60.min_bitrate_bps());
        assert_eq!(desired.load(Ordering::Acquire), reduced_bps);
        let snap = telemetry.snapshot();
        assert_eq!(snap.target_bitrate_bps, reduced_bps);
        assert_eq!(snap.congestion_level(), CongestionLevel::Severe);
        assert!(snap.abr_adjustments_count >= 2);
        assert_eq!(
            pipeline.active_backend(),
            Some(LinuxCodecBackend::VaApiHardware)
        );
        assert!(!pipeline.is_audio_only());
    }

    #[tokio::test]
    async fn test_audio_only_pipeline_guards_bypass_video_and_abr() {
        let telemetry = EngineTelemetry::new();
        telemetry.audio_only_mode.store(true, Ordering::Relaxed);
        let desired = Arc::new(AtomicU32::new(0));
        let mut pipeline = LinuxCastPipeline {
            backend: None,
            encoder_label: "Audio Only".to_string(),
            canvas_dims: (0, 0),
            fps: 0,
            audio_only: true,
            quality_preset: AtomicU8::new(quality_preset_to_u8(StreamQualityPreset::Auto)),
            desired_bitrate_bps: Arc::clone(&desired),
            abr_controller: Mutex::new(AdaptiveBitrateController::new(StreamQualityPreset::Auto)),
            prefer_dmabuf: false,
            audio_target: None,
            audio_sample_rate: 48_000,
            virtual_sink_description: None,
            standalone_audio_config: None,
            clock_base: Arc::new(MonotonicClockBase::now()),
            frame_tx: None,
            video_ring: Arc::new(FramePoolRingBuffer::<16>::new(0)),
            video_notify: Arc::new(Notify::new()),
            source_ended_notify: Arc::new(Notify::new()),
            source_watch: VideoSourceWatchState::new(0),
            next_source_generation: 1,
            audio_ring: Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new()),
            audio_notify: Arc::new(Notify::new()),
            telemetry: Arc::clone(&telemetry),
            latest_avcc: Arc::new(Mutex::new(None)),
            avcc_generation: Arc::new(AtomicU64::new(0)),
            keyframe_requested: Arc::new(AtomicBool::new(false)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            pw_video: None,
            pw_audio: None,
            encoder_thread: None,
            portal: None,
        };

        assert!(pipeline.is_audio_only());
        assert_eq!(pipeline.active_backend(), None);
        assert_eq!(pipeline.canvas_dimensions(), (0, 0));
        assert_eq!(pipeline.fps(), 0);
        assert!(!pipeline.is_video_source_ended());
        assert_eq!(pipeline.video_ring().slot_capacity_bytes(), 0);
        assert!(telemetry.snapshot().audio_only_mode);

        // Video bitrate/ABR controls are safe no-ops in audio-only mode
        pipeline.update_bitrate(6_000_000);
        assert_eq!(desired.load(Ordering::Acquire), 0);
        assert_eq!(pipeline.set_quality_preset(StreamQualityPreset::Hd60), None);
        assert_eq!(
            pipeline.observe_transport_stats(1_000_000_000, &AdaptiveBitrateSample::default()),
            None
        );

        // Switching video capture mode in audio-only mode returns Unsupported
        let err = pipeline
            .set_capture_mode(CaptureTargetMode::PrimaryMonitor { connector: None }, true)
            .await
            .expect_err("set_capture_mode must reject audio-only pipeline");
        assert!(matches!(err, CoreError::Unsupported(_)));
    }
}
