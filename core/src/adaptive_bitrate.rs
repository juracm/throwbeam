// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure `sans-I/O` adaptive bitrate (ABR) controller and stream quality presets.
//!
//! Provides deterministic AIMD (Additive Increase / Multiplicative Decrease) congestion
//! control driven by [`SinkTransportStats`] plus optional RTT, Wi-Fi RSSI/link-quality,
//! frame-drop, and send-queue backpressure telemetry.
//!
//! All timestamps are injected monotonically in nanoseconds ([`TimestampNs`]) with zero
//! clock reads, socket calls, or `unsafe` code.

#![forbid(unsafe_code)]

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::sans_io::TimestampNs;
use crate::traits::SinkTransportStats;

/// User-selectable streaming quality preset defining output canvas geometry, target frame rate,
/// and the `[min, max]` bitrate envelope used by [`AdaptiveBitrateController`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StreamQualityPreset {
    /// Adaptive quality: 1920x1080 @ 60 fps canvas with a wide 2.5–16 Mbps adaptation envelope
    /// (starting at 14 Mbps) for hands-free wireless casting.
    #[default]
    Auto,
    /// High-motion 1920x1080 @ 60 fps preset (6–18 Mbps envelope, starting at 14 Mbps).
    FullHd60,
    /// Sharp-text / presentation 1920x1080 @ 30 fps preset (3–12 Mbps envelope, starting at 8 Mbps).
    FullHd30,
    /// Low-bandwidth / crowded-Wi-Fi 1280x720 @ 60 fps preset (2–10 Mbps envelope, starting at 7.5 Mbps).
    Hd60,
}

/// Error returned when parsing an unrecognized [`StreamQualityPreset`] string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseStreamQualityPresetError {
    input: String,
}

impl ParseStreamQualityPresetError {
    /// Returns the rejected raw input string.
    pub fn input(&self) -> &str {
        &self.input
    }
}

impl fmt::Display for ParseStreamQualityPresetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown stream quality preset {:?} (expected one of: auto, 1080p60, 1080p30, 720p60)",
            self.input
        )
    }
}

impl std::error::Error for ParseStreamQualityPresetError {}

impl StreamQualityPreset {
    /// All supported quality presets in UI display order.
    pub const ALL: [Self; 4] = [Self::Auto, Self::FullHd60, Self::FullHd30, Self::Hd60];

    /// Canonical CLI/serialized slug for this preset (`"auto"`, `"1080p60"`, `"1080p30"`, `"720p60"`).
    #[inline]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::FullHd60 => "1080p60",
            Self::FullHd30 => "1080p30",
            Self::Hd60 => "720p60",
        }
    }

    /// Output canvas width in pixels (always even).
    #[inline]
    pub const fn canvas_width(&self) -> u32 {
        match self {
            Self::Auto | Self::FullHd60 | Self::FullHd30 => 1920,
            Self::Hd60 => 1280,
        }
    }

    /// Output canvas height in pixels (always even).
    #[inline]
    pub const fn canvas_height(&self) -> u32 {
        match self {
            Self::Auto | Self::FullHd60 | Self::FullHd30 => 1080,
            Self::Hd60 => 720,
        }
    }

    /// Output canvas dimensions `(width, height)` in pixels.
    #[inline]
    pub const fn canvas_dimensions(&self) -> (u32, u32) {
        (self.canvas_width(), self.canvas_height())
    }

    /// Target video capture and encoding frame rate in frames per second.
    #[inline]
    pub const fn target_fps(&self) -> u32 {
        match self {
            Self::Auto | Self::FullHd60 | Self::Hd60 => 60,
            Self::FullHd30 => 30,
        }
    }

    /// Recommended keyframe (IDR) GOP interval in frames (`2.0 s` at [`Self::target_fps`]).
    #[inline]
    pub const fn gop_size(&self) -> u32 {
        self.target_fps() * 2
    }

    /// Initial target bitrate in bits per second when starting a stream on this preset.
    #[inline]
    pub const fn initial_bitrate_bps(&self) -> u32 {
        match self {
            Self::Auto | Self::FullHd60 => 14_000_000,
            Self::FullHd30 => 8_000_000,
            Self::Hd60 => 7_500_000,
        }
    }

    /// Minimum allowed adaptive bitrate floor in bits per second for this preset.
    #[inline]
    pub const fn min_bitrate_bps(&self) -> u32 {
        match self {
            Self::Auto => 2_500_000,
            Self::FullHd60 => 6_000_000,
            Self::FullHd30 => 3_000_000,
            Self::Hd60 => 2_000_000,
        }
    }

    /// Maximum allowed adaptive bitrate ceiling in bits per second for this preset.
    #[inline]
    pub const fn max_bitrate_bps(&self) -> u32 {
        match self {
            Self::Auto => 16_000_000,
            Self::FullHd60 => 18_000_000,
            Self::FullHd30 => 12_000_000,
            Self::Hd60 => 10_000_000,
        }
    }

    /// Inclusive `[min_bps, max_bps]` bitrate bounds in bits per second.
    #[inline]
    pub const fn bitrate_bounds_bps(&self) -> (u32, u32) {
        (self.min_bitrate_bps(), self.max_bitrate_bps())
    }

    /// Clamps an arbitrary bitrate (bps) into this preset's `[min_bitrate_bps, max_bitrate_bps]`.
    #[inline]
    pub const fn clamp_bitrate_bps(&self, bitrate_bps: u32) -> u32 {
        let min_bps = self.min_bitrate_bps();
        let max_bps = self.max_bitrate_bps();
        if bitrate_bps < min_bps {
            min_bps
        } else if bitrate_bps > max_bps {
            max_bps
        } else {
            bitrate_bps
        }
    }
}

impl fmt::Display for StreamQualityPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StreamQualityPreset {
    type Err = ParseStreamQualityPresetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "1080p60" | "1080p" | "fullhd60" | "full-hd-60" | "full_hd_60" | "fhd60" => {
                Ok(Self::FullHd60)
            }
            "1080p30" | "fullhd30" | "full-hd-30" | "full_hd_30" | "fhd30" => Ok(Self::FullHd30),
            "720p60" | "720p" | "hd60" | "hd-60" | "hd_60" => Ok(Self::Hd60),
            _ => Err(ParseStreamQualityPresetError {
                input: s.to_string(),
            }),
        }
    }
}

/// Instantaneous link congestion classification computed from transport and Wi-Fi telemetry.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum CongestionLevel {
    /// Healthy, low-latency, loss-free link; eligible for smooth upward recovery probing.
    #[default]
    None,
    /// Mild latency elevation, isolated loss, or weak Wi-Fi RSSI; hold current bitrate steady.
    Mild,
    /// Moderate congestion (RTT spike, elevated write latency, NACK/retransmit burst, dropped
    /// frames, queue backpressure, or poor Wi-Fi RSSI); step bitrate down after hysteresis.
    Moderate,
    /// Severe congestion (high RTT spike, heavy packet loss, burst frame drops, or near-full
    /// send queue); step bitrate down aggressively on the next cooldown boundary.
    Severe,
}

impl CongestionLevel {
    /// Canonical lowercase label (`"none"`, `"mild"`, `"moderate"`, `"severe"`).
    #[inline]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Mild => "mild",
            Self::Moderate => "moderate",
            Self::Severe => "severe",
        }
    }

    /// Compact ordinal (`0..=3`) for lock-free atomic telemetry storage.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Mild => 1,
            Self::Moderate => 2,
            Self::Severe => 3,
        }
    }

    /// Restores a [`CongestionLevel`] from its [`Self::as_u8`] ordinal (clamping unknown values to `Severe`).
    #[inline]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::None,
            1 => Self::Mild,
            2 => Self::Moderate,
            _ => Self::Severe,
        }
    }
}

impl fmt::Display for CongestionLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Telemetry observation passed into [`AdaptiveBitrateController::observe`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveBitrateSample {
    /// Cumulative sink transport statistics (packet/frame totals, audio NACKs/retransmits,
    /// and smoothed TCP socket write latency in microseconds).
    pub transport: SinkTransportStats,
    /// Optional round-trip time sample in microseconds (e.g. from timing exchange or `TCP_INFO`).
    pub rtt_us: Option<u64>,
    /// Optional Wi-Fi RSSI in dBm (negative values such as `-48` strong, `-76` poor; `0` ignored).
    pub wifi_signal_dbm: Option<i32>,
    /// Optional Linux `cfg80211` link quality (`1..=70`; `<= 0` ignored when unset).
    pub wifi_link_quality: Option<i32>,
    /// Cumulative dropped video frames or ring-buffer overruns (send-queue backpressure).
    pub dropped_video_frames: u64,
    /// Current number of queued frames waiting to be transmitted.
    pub send_queue_depth: u32,
    /// Capacity of the outbound send queue (e.g. `16` slots). `0` indicates unknown capacity.
    pub send_queue_capacity: u32,
}

impl AdaptiveBitrateSample {
    /// Constructs a sample carrying only [`SinkTransportStats`] with all optional signals unset.
    #[inline]
    pub const fn from_transport(transport: SinkTransportStats) -> Self {
        Self {
            transport,
            rtt_us: None,
            wifi_signal_dbm: None,
            wifi_link_quality: None,
            dropped_video_frames: 0,
            send_queue_depth: 0,
            send_queue_capacity: 0,
        }
    }
}

/// Tuning parameters for the AIMD [`AdaptiveBitrateController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveBitrateConfig {
    /// Minimum cooldown between consecutive bitrate step-downs (nanoseconds). Default: `1.5 s`.
    pub step_down_cooldown_ns: u64,
    /// Minimum cooldown after any bitrate change or congestion signal before probing upward
    /// (nanoseconds). Default: `4.0 s`.
    pub recovery_cooldown_ns: u64,
    /// Continuous congestion-free observation duration required before each additive probe step
    /// upward (nanoseconds). Default: `3.0 s`.
    pub stable_window_ns: u64,
    /// Multiplicative decrease factor on [`CongestionLevel::Moderate`] in permille (`100..=990`).
    /// Default: `800` (`0.80x`, a 20% reduction).
    pub moderate_decrease_permille: u32,
    /// Multiplicative decrease factor on [`CongestionLevel::Severe`] in permille (`100..=990`).
    /// Default: `650` (`0.65x`, a 35% reduction).
    pub severe_decrease_permille: u32,
    /// Base additive bitrate increase per stable probe interval (bps). Default: `500_000` (0.5 Mbps).
    pub recovery_step_bps: u32,
    /// Proportional recovery boost in permille of remaining headroom `(max_bps - current_bps)`.
    /// Default: `50` (5%).
    pub recovery_headroom_permille: u32,
    /// Deadband minimum change (bps) required before emitting an encoder bitrate update
    /// (unless clamping directly to a preset bound). Default: `250_000` (250 kbps).
    pub min_update_delta_bps: u32,
    /// Consecutive [`CongestionLevel::Moderate`] samples required before stepping down
    /// (hysteresis filter against isolated single-sample jitter). Default: `2`.
    pub congestion_hysteresis_samples: u32,
    /// Effective RTT / write-latency threshold for [`CongestionLevel::Mild`] (us). Default: `25 ms`.
    pub mild_latency_us: u64,
    /// Effective RTT / write-latency threshold for [`CongestionLevel::Moderate`] (us). Default: `50 ms`.
    pub moderate_latency_us: u64,
    /// Effective RTT / write-latency threshold for [`CongestionLevel::Severe`] (us). Default: `100 ms`.
    pub severe_latency_us: u64,
    /// Relative RTT spike ratio over the EWMA baseline (permille) that upgrades mild latency into
    /// [`CongestionLevel::Moderate`]. Default: `2_000` (`2.0x` baseline).
    pub rtt_spike_permille: u32,
    /// Packet-loss / audio NACK+retransmit ratio (permille) for [`CongestionLevel::Moderate`].
    /// Default: `20` (2.0%).
    pub moderate_loss_permille: u32,
    /// Packet-loss / audio NACK+retransmit ratio (permille) for [`CongestionLevel::Severe`].
    /// Default: `50` (5.0%).
    pub severe_loss_permille: u32,
    /// Send-queue occupancy percentage (`1..=100`) for [`CongestionLevel::Moderate`]. Default: `50%`.
    pub moderate_queue_pct: u32,
    /// Send-queue occupancy percentage (`1..=100`) for [`CongestionLevel::Severe`]. Default: `75%`.
    pub severe_queue_pct: u32,
    /// Wi-Fi RSSI threshold (dBm) for [`CongestionLevel::Mild`] hold. Default: `-68 dBm`.
    pub weak_wifi_dbm: i32,
    /// Wi-Fi RSSI threshold (dBm) for [`CongestionLevel::Moderate`] step-down. Default: `-75 dBm`.
    pub poor_wifi_dbm: i32,
}

impl Default for AdaptiveBitrateConfig {
    fn default() -> Self {
        Self {
            step_down_cooldown_ns: 1_500_000_000,
            recovery_cooldown_ns: 4_000_000_000,
            stable_window_ns: 3_000_000_000,
            moderate_decrease_permille: 800,
            severe_decrease_permille: 650,
            recovery_step_bps: 500_000,
            recovery_headroom_permille: 50,
            min_update_delta_bps: 250_000,
            congestion_hysteresis_samples: 2,
            mild_latency_us: 25_000,
            moderate_latency_us: 50_000,
            severe_latency_us: 100_000,
            rtt_spike_permille: 2_000,
            moderate_loss_permille: 20,
            severe_loss_permille: 50,
            moderate_queue_pct: 50,
            severe_queue_pct: 75,
            weak_wifi_dbm: -68,
            poor_wifi_dbm: -75,
        }
    }
}

/// Point-in-time snapshot of [`AdaptiveBitrateController`] state for telemetry and UI badges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveBitrateState {
    /// Currently applied encoder target bitrate in bits per second.
    pub current_bitrate_bps: u32,
    /// Latest controller target bitrate in bits per second (may lead `current_bitrate_bps`
    /// while waiting out a hysteresis or cooldown window).
    pub target_bitrate_bps: u32,
    /// Active quality preset governing canvas dimensions, fps, and `[min, max]` bitrate bounds.
    pub preset: StreamQualityPreset,
    /// Most recently classified congestion level.
    pub congestion_level: CongestionLevel,
    /// Total number of applied bitrate adjustments since initialization or last reset.
    pub adjustments_count: u64,
}

impl Default for AdaptiveBitrateState {
    fn default() -> Self {
        let preset = StreamQualityPreset::Auto;
        let initial = preset.initial_bitrate_bps();
        Self {
            current_bitrate_bps: initial,
            target_bitrate_bps: initial,
            preset,
            congestion_level: CongestionLevel::None,
            adjustments_count: 0,
        }
    }
}

/// Pure `sans-I/O` AIMD adaptive bitrate controller for wireless display streaming.
///
/// Consumes periodic [`AdaptiveBitrateSample`] (or [`SinkTransportStats`]) observations stamped
/// with caller-supplied monotonic nanoseconds ([`TimestampNs`]) and returns `Some(new_bitrate_bps)`
/// whenever the active H.264 encoder should dynamically update its target bitrate.
///
/// # Algorithm Summary
///
/// - **Multiplicative decrease:** Severe congestion (high RTT / write latency, heavy NACK/retransmit
///   loss, burst frame drops, or near-full send queue) steps down immediately once
///   `step_down_cooldown_ns` has elapsed. Moderate congestion requires
///   `congestion_hysteresis_samples` consecutive observations to filter isolated Wi-Fi jitter.
/// - **Hold band:** Mild congestion (slightly elevated latency, isolated NACK, or weak RSSI)
///   resets the upward-probe stability timer and holds the current bitrate steady without oscillating.
/// - **Smooth additive probe recovery:** After `stable_window_ns` of clean observations AND
///   `recovery_cooldown_ns` since the last adjustment or congestion event, bitrate probes upward
///   in smooth bounded increments up to the active preset's `max_bitrate_bps`.
/// - **Preset clamping:** Bitrate is always clamped strictly to `[preset.min_bitrate_bps(),
///   preset.max_bitrate_bps()]`.
#[derive(Debug, Clone)]
pub struct AdaptiveBitrateController {
    preset: StreamQualityPreset,
    config: AdaptiveBitrateConfig,
    current_bitrate_bps: u32,
    target_bitrate_bps: u32,
    congestion_level: CongestionLevel,
    adjustments_count: u64,
    consecutive_moderate_samples: u32,
    stable_since_ns: Option<TimestampNs>,
    last_adjustment_ns: Option<TimestampNs>,
    last_congestion_ns: Option<TimestampNs>,
    last_sample_ns: Option<TimestampNs>,
    baseline_rtt_us: Option<u64>,
    prev_transport: SinkTransportStats,
    prev_dropped_video_frames: u64,
}

impl Default for AdaptiveBitrateController {
    fn default() -> Self {
        Self::new(StreamQualityPreset::Auto)
    }
}

impl AdaptiveBitrateController {
    /// Creates a new controller initialized to `preset`'s initial bitrate with default AIMD tuning.
    pub fn new(preset: StreamQualityPreset) -> Self {
        Self::with_config(preset, AdaptiveBitrateConfig::default())
    }

    /// Creates a new controller with explicit [`AdaptiveBitrateConfig`] tuning parameters.
    pub fn with_config(preset: StreamQualityPreset, config: AdaptiveBitrateConfig) -> Self {
        let initial = preset.clamp_bitrate_bps(preset.initial_bitrate_bps());
        Self {
            preset,
            config,
            current_bitrate_bps: initial,
            target_bitrate_bps: initial,
            congestion_level: CongestionLevel::None,
            adjustments_count: 0,
            consecutive_moderate_samples: 0,
            stable_since_ns: None,
            last_adjustment_ns: None,
            last_congestion_ns: None,
            last_sample_ns: None,
            baseline_rtt_us: None,
            prev_transport: SinkTransportStats::default(),
            prev_dropped_video_frames: 0,
        }
    }

    /// Returns a point-in-time [`AdaptiveBitrateState`] snapshot for telemetry/UI display.
    #[inline]
    pub fn state(&self) -> AdaptiveBitrateState {
        AdaptiveBitrateState {
            current_bitrate_bps: self.current_bitrate_bps,
            target_bitrate_bps: self.target_bitrate_bps,
            preset: self.preset,
            congestion_level: self.congestion_level,
            adjustments_count: self.adjustments_count,
        }
    }

    /// Returns the active [`StreamQualityPreset`].
    #[inline]
    pub fn preset(&self) -> StreamQualityPreset {
        self.preset
    }

    /// Returns the active [`AdaptiveBitrateConfig`].
    #[inline]
    pub fn config(&self) -> AdaptiveBitrateConfig {
        self.config
    }

    /// Returns the currently applied target bitrate in bits per second.
    #[inline]
    pub fn current_bitrate_bps(&self) -> u32 {
        self.current_bitrate_bps
    }

    /// Returns the latest computed target bitrate in bits per second.
    #[inline]
    pub fn target_bitrate_bps(&self) -> u32 {
        self.target_bitrate_bps
    }

    /// Returns the most recently classified [`CongestionLevel`].
    #[inline]
    pub fn congestion_level(&self) -> CongestionLevel {
        self.congestion_level
    }

    /// Returns the total number of applied bitrate adjustments.
    #[inline]
    pub fn adjustments_count(&self) -> u64 {
        self.adjustments_count
    }

    /// Synchronizes cumulative transport/drop baselines without triggering an adjustment.
    ///
    /// Useful when attaching a controller to an already-running session whose cumulative
    /// counters are non-zero.
    pub fn sync_baseline(&mut self, now_ns: TimestampNs, sample: &AdaptiveBitrateSample) {
        self.prev_transport = sample.transport;
        self.prev_dropped_video_frames = sample.dropped_video_frames;
        self.last_sample_ns = Some(now_ns);
        self.stable_since_ns = Some(now_ns);
        let eff_latency_us = sample
            .rtt_us
            .unwrap_or(0)
            .max(sample.transport.avg_write_latency_us);
        if eff_latency_us > 0 && eff_latency_us < self.config.moderate_latency_us {
            self.baseline_rtt_us = Some(eff_latency_us);
        }
    }

    /// Resets dynamic congestion/cooldown history and restores the active preset's initial bitrate.
    pub fn reset(&mut self) {
        let initial = self
            .preset
            .clamp_bitrate_bps(self.preset.initial_bitrate_bps());
        self.current_bitrate_bps = initial;
        self.target_bitrate_bps = initial;
        self.congestion_level = CongestionLevel::None;
        self.adjustments_count = 0;
        self.consecutive_moderate_samples = 0;
        self.stable_since_ns = None;
        self.last_adjustment_ns = None;
        self.last_congestion_ns = None;
        self.last_sample_ns = None;
        self.baseline_rtt_us = None;
        self.prev_transport = SinkTransportStats::default();
        self.prev_dropped_video_frames = 0;
    }

    /// Switches the active [`StreamQualityPreset`] and returns `Some(new_bitrate_bps)` if the
    /// applied target bitrate changed.
    ///
    /// Resets the bitrate cleanly to the new preset's initial target (guaranteed within the new
    /// preset's `[min_bitrate_bps, max_bitrate_bps]` bounds) and clears pending hysteresis state.
    pub fn set_preset(&mut self, preset: StreamQualityPreset) -> Option<u32> {
        if preset == self.preset {
            return None;
        }
        self.preset = preset;
        let next_bps = preset.clamp_bitrate_bps(preset.initial_bitrate_bps());
        self.target_bitrate_bps = next_bps;
        self.consecutive_moderate_samples = 0;
        self.stable_since_ns = self.last_sample_ns;
        self.congestion_level = CongestionLevel::None;
        if next_bps != self.current_bitrate_bps {
            self.current_bitrate_bps = next_bps;
            self.adjustments_count = self.adjustments_count.saturating_add(1);
            if self.last_sample_ns.is_some() {
                self.last_adjustment_ns = self.last_sample_ns;
            }
            Some(next_bps)
        } else {
            None
        }
    }

    /// Convenience wrapper observing raw [`SinkTransportStats`] without Wi-Fi or queue extras.
    pub fn observe_transport_stats(
        &mut self,
        now_ns: TimestampNs,
        stats: &SinkTransportStats,
    ) -> Option<u32> {
        let sample = AdaptiveBitrateSample::from_transport(*stats);
        self.observe(now_ns, &sample)
    }

    /// Feeds a new telemetry observation at monotonic timestamp `now_ns` and returns
    /// `Some(new_bitrate_bps)` when the encoder bitrate should be updated.
    pub fn observe(&mut self, now_ns: TimestampNs, sample: &AdaptiveBitrateSample) -> Option<u32> {
        // Guard against non-monotonic caller clocks by clamping effective timestamp forward.
        let effective_now_ns = match self.last_sample_ns {
            Some(prev) if now_ns < prev => prev,
            _ => now_ns,
        };

        let level = self.classify_sample(sample);
        self.congestion_level = level;

        // Advance cumulative baselines before applying state transitions.
        self.prev_transport = sample.transport;
        self.prev_dropped_video_frames = sample.dropped_video_frames;
        self.last_sample_ns = Some(effective_now_ns);

        let (min_bps, max_bps) = self.preset.bitrate_bounds_bps();
        // Keep current bitrate invariant inside preset bounds even after external config changes.
        self.current_bitrate_bps = self.current_bitrate_bps.clamp(min_bps, max_bps);

        match level {
            CongestionLevel::Severe => {
                self.stable_since_ns = None;
                self.last_congestion_ns = Some(effective_now_ns);
                self.consecutive_moderate_samples =
                    self.consecutive_moderate_samples.saturating_add(1);

                let factor = self.config.severe_decrease_permille.clamp(100, 990);
                let desired = scale_bitrate_permille(self.current_bitrate_bps, factor)
                    .clamp(min_bps, max_bps);
                self.target_bitrate_bps = desired;

                let cooldown_ok = self.last_adjustment_ns.is_none_or(|last| {
                    effective_now_ns.saturating_sub(last) >= self.config.step_down_cooldown_ns
                });
                if cooldown_ok && self.should_apply_decrease(desired, min_bps) {
                    self.apply_bitrate(effective_now_ns, desired);
                    self.consecutive_moderate_samples = 0;
                    Some(desired)
                } else {
                    None
                }
            }
            CongestionLevel::Moderate => {
                self.stable_since_ns = None;
                self.last_congestion_ns = Some(effective_now_ns);
                self.consecutive_moderate_samples =
                    self.consecutive_moderate_samples.saturating_add(1);

                let factor = self.config.moderate_decrease_permille.clamp(100, 990);
                let desired = scale_bitrate_permille(self.current_bitrate_bps, factor)
                    .clamp(min_bps, max_bps);
                self.target_bitrate_bps = desired;

                let required_samples = self.config.congestion_hysteresis_samples.max(1);
                let hysteresis_ok = self.consecutive_moderate_samples >= required_samples;
                let cooldown_ok = self.last_adjustment_ns.is_none_or(|last| {
                    effective_now_ns.saturating_sub(last) >= self.config.step_down_cooldown_ns
                });

                if hysteresis_ok && cooldown_ok && self.should_apply_decrease(desired, min_bps) {
                    self.apply_bitrate(effective_now_ns, desired);
                    self.consecutive_moderate_samples = 0;
                    Some(desired)
                } else {
                    None
                }
            }
            CongestionLevel::Mild => {
                // Hold band: do not step down and do not probe upward.
                self.stable_since_ns = None;
                self.last_congestion_ns = Some(effective_now_ns);
                self.consecutive_moderate_samples = 0;
                self.target_bitrate_bps = self.current_bitrate_bps;
                None
            }
            CongestionLevel::None => {
                self.consecutive_moderate_samples = 0;
                let stable_start = *self.stable_since_ns.get_or_insert(effective_now_ns);

                if self.current_bitrate_bps >= max_bps {
                    self.target_bitrate_bps = max_bps;
                    return None;
                }

                let stable_elapsed = effective_now_ns.saturating_sub(stable_start);
                let since_last_adj = self
                    .last_adjustment_ns
                    .map_or(u64::MAX, |last| effective_now_ns.saturating_sub(last));
                let since_last_cong = self
                    .last_congestion_ns
                    .map_or(u64::MAX, |last| effective_now_ns.saturating_sub(last));

                if stable_elapsed < self.config.stable_window_ns
                    || since_last_adj < self.config.recovery_cooldown_ns
                    || since_last_cong < self.config.recovery_cooldown_ns
                {
                    self.target_bitrate_bps = self.current_bitrate_bps;
                    return None;
                }

                let headroom = max_bps.saturating_sub(self.current_bitrate_bps);
                let prop_permille = self.config.recovery_headroom_permille.min(500);
                let prop_bonus = ((u64::from(headroom) * u64::from(prop_permille)) / 1_000) as u32;
                let step = self
                    .config
                    .recovery_step_bps
                    .saturating_add(prop_bonus)
                    .max(self.config.min_update_delta_bps.max(1));
                let desired = self.current_bitrate_bps.saturating_add(step).min(max_bps);
                self.target_bitrate_bps = desired;

                if self.should_apply_increase(desired, max_bps) {
                    self.apply_bitrate(effective_now_ns, desired);
                    // Restart the stable probe window so subsequent steps ramp smoothly.
                    self.stable_since_ns = Some(effective_now_ns);
                    Some(desired)
                } else {
                    None
                }
            }
        }
    }

    fn classify_sample(&mut self, sample: &AdaptiveBitrateSample) -> CongestionLevel {
        let latency_level = self.classify_latency(sample);
        let loss_level = self.classify_loss(sample);
        let drop_level = self.classify_drops_and_queue(sample);
        let wifi_level = self.classify_wifi(sample);
        latency_level
            .max(loss_level)
            .max(drop_level)
            .max(wifi_level)
    }

    fn classify_latency(&mut self, sample: &AdaptiveBitrateSample) -> CongestionLevel {
        let eff_latency_us = sample
            .rtt_us
            .unwrap_or(0)
            .max(sample.transport.avg_write_latency_us);
        if eff_latency_us == 0 {
            return CongestionLevel::None;
        }

        let spike_detected = self.baseline_rtt_us.is_some_and(|base| {
            base > 0
                && eff_latency_us >= self.config.mild_latency_us
                && u128::from(eff_latency_us).saturating_mul(1_000)
                    >= u128::from(base).saturating_mul(u128::from(self.config.rtt_spike_permille))
        });

        let level = if eff_latency_us >= self.config.severe_latency_us {
            CongestionLevel::Severe
        } else if eff_latency_us >= self.config.moderate_latency_us || spike_detected {
            CongestionLevel::Moderate
        } else if eff_latency_us >= self.config.mild_latency_us {
            CongestionLevel::Mild
        } else {
            CongestionLevel::None
        };

        // Track healthy minimum/EWMA baseline RTT without letting congestion spikes drag it upward.
        match self.baseline_rtt_us {
            None => {
                if eff_latency_us < self.config.moderate_latency_us {
                    self.baseline_rtt_us = Some(eff_latency_us);
                }
            }
            Some(base) => {
                if eff_latency_us <= base {
                    let updated = (u128::from(base)
                        .saturating_mul(3)
                        .saturating_add(u128::from(eff_latency_us))
                        / 4)
                    .min(u128::from(u64::MAX)) as u64;
                    self.baseline_rtt_us = Some(updated);
                } else if eff_latency_us < self.config.moderate_latency_us && !spike_detected {
                    let updated = (u128::from(base)
                        .saturating_mul(15)
                        .saturating_add(u128::from(eff_latency_us))
                        / 16)
                        .min(u128::from(u64::MAX)) as u64;
                    self.baseline_rtt_us = Some(updated);
                }
            }
        }

        level
    }

    fn classify_loss(&self, sample: &AdaptiveBitrateSample) -> CongestionLevel {
        // Minimum packet denominator used for loss-ratio classification so high-frequency polling
        // (e.g. 4 Hz ~31 audio packets/tick) or stream resume cannot amplify 1-2 NACKs into a
        // false Severe ratio.
        const MIN_LOSS_RATIO_DENOMINATOR_PKTS: u64 = 50;

        let delta_audio_pkts = sample
            .transport
            .audio_packets_sent
            .saturating_sub(self.prev_transport.audio_packets_sent);
        let delta_nacks = sample
            .transport
            .audio_nacks_received
            .saturating_sub(self.prev_transport.audio_nacks_received);
        let delta_retrans = sample
            .transport
            .audio_retransmits_sent
            .saturating_sub(self.prev_transport.audio_retransmits_sent);
        let delta_loss = delta_nacks.max(delta_retrans);
        if delta_loss == 0 {
            return CongestionLevel::None;
        }
        // An isolated single audio NACK is always a hold-band (Mild) event regardless of polling
        // cadence or low packet count, never triggering Moderate/Severe bitrate drops.
        if delta_loss == 1 {
            return CongestionLevel::Mild;
        }

        if delta_audio_pkts > 0 {
            let effective_pkts = delta_audio_pkts.max(MIN_LOSS_RATIO_DENOMINATOR_PKTS);
            let loss_permille = delta_loss
                .saturating_mul(1_000)
                .checked_div(effective_pkts)
                .unwrap_or(0);
            if (delta_loss >= 3 && loss_permille >= u64::from(self.config.severe_loss_permille))
                || delta_loss >= 8
            {
                CongestionLevel::Severe
            } else if (delta_loss >= 2
                && loss_permille >= u64::from(self.config.moderate_loss_permille))
                || delta_loss >= 3
            {
                CongestionLevel::Moderate
            } else {
                CongestionLevel::Mild
            }
        } else if delta_loss >= 5 {
            CongestionLevel::Severe
        } else {
            CongestionLevel::Moderate
        }
    }

    fn classify_drops_and_queue(&self, sample: &AdaptiveBitrateSample) -> CongestionLevel {
        let delta_drops = sample
            .dropped_video_frames
            .saturating_sub(self.prev_dropped_video_frames);
        let drop_level = if delta_drops >= 3 {
            CongestionLevel::Severe
        } else if delta_drops >= 1 {
            CongestionLevel::Moderate
        } else {
            CongestionLevel::None
        };

        let queue_level = if sample.send_queue_capacity > 0 {
            let pct = (u64::from(sample.send_queue_depth).saturating_mul(100)
                / u64::from(sample.send_queue_capacity))
            .min(100) as u32;
            if pct >= self.config.severe_queue_pct {
                CongestionLevel::Severe
            } else if pct >= self.config.moderate_queue_pct {
                CongestionLevel::Moderate
            } else if pct >= 30 {
                CongestionLevel::Mild
            } else {
                CongestionLevel::None
            }
        } else {
            CongestionLevel::None
        };

        drop_level.max(queue_level)
    }

    fn classify_wifi(&self, sample: &AdaptiveBitrateSample) -> CongestionLevel {
        let rssi_level = match sample.wifi_signal_dbm {
            // `0` represents "not connected via Wi-Fi / metric unavailable".
            Some(dbm) if dbm < 0 => {
                if dbm <= self.config.poor_wifi_dbm.saturating_sub(7) {
                    CongestionLevel::Severe
                } else if dbm <= self.config.poor_wifi_dbm {
                    CongestionLevel::Moderate
                } else if dbm <= self.config.weak_wifi_dbm {
                    CongestionLevel::Mild
                } else {
                    CongestionLevel::None
                }
            }
            _ => CongestionLevel::None,
        };

        let quality_level = match sample.wifi_link_quality {
            Some(q) if q > 0 => {
                if q <= 25 {
                    CongestionLevel::Moderate
                } else if q <= 38 {
                    CongestionLevel::Mild
                } else {
                    CongestionLevel::None
                }
            }
            _ => CongestionLevel::None,
        };

        rssi_level.max(quality_level)
    }

    #[inline]
    fn should_apply_decrease(&self, desired: u32, min_bps: u32) -> bool {
        desired < self.current_bitrate_bps
            && (self.current_bitrate_bps - desired >= self.config.min_update_delta_bps
                || desired == min_bps)
    }

    #[inline]
    fn should_apply_increase(&self, desired: u32, max_bps: u32) -> bool {
        desired > self.current_bitrate_bps
            && (desired - self.current_bitrate_bps >= self.config.min_update_delta_bps
                || desired == max_bps)
    }

    #[inline]
    fn apply_bitrate(&mut self, now_ns: TimestampNs, next_bps: u32) {
        self.current_bitrate_bps = next_bps;
        self.target_bitrate_bps = next_bps;
        self.last_adjustment_ns = Some(now_ns);
        self.adjustments_count = self.adjustments_count.saturating_add(1);
    }
}

#[inline]
fn scale_bitrate_permille(bitrate_bps: u32, permille: u32) -> u32 {
    ((u64::from(bitrate_bps) * u64::from(permille)) / 1_000) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1_000_000_000;

    fn healthy_sample(sec: u64) -> AdaptiveBitrateSample {
        AdaptiveBitrateSample {
            transport: SinkTransportStats {
                video_frames_sent: sec * 60,
                video_keyframes_sent: sec / 2 + 1,
                video_bytes_sent: sec * 1_500_000,
                audio_packets_sent: sec * 125,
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
        }
    }

    #[test]
    fn test_quality_preset_display_from_str_serde_and_bounds() {
        for preset in StreamQualityPreset::ALL {
            let text = preset.to_string();
            let parsed = StreamQualityPreset::from_str(&text).expect("round-trip preset parse");
            assert_eq!(parsed, preset);

            let json = serde_json::to_string(&preset).expect("serialize preset");
            let back: StreamQualityPreset =
                serde_json::from_str(&json).expect("deserialize preset");
            assert_eq!(back, preset);

            let (w, h) = preset.canvas_dimensions();
            assert_eq!(w % 2, 0);
            assert_eq!(h % 2, 0);
            assert!(preset.target_fps() == 30 || preset.target_fps() == 60);
            assert_eq!(preset.gop_size(), preset.target_fps() * 2);
            assert!(preset.min_bitrate_bps() < preset.initial_bitrate_bps());
            assert!(preset.initial_bitrate_bps() <= preset.max_bitrate_bps());
            assert_eq!(
                preset.clamp_bitrate_bps(0),
                preset.min_bitrate_bps(),
                "clamp lower bound"
            );
            assert_eq!(
                preset.clamp_bitrate_bps(u32::MAX),
                preset.max_bitrate_bps(),
                "clamp upper bound"
            );
        }

        // Case-insensitive and ergonomic aliases
        assert_eq!(
            StreamQualityPreset::from_str(" AUTO ").expect("auto"),
            StreamQualityPreset::Auto
        );
        assert_eq!(
            StreamQualityPreset::from_str("1080P60").expect("1080p60"),
            StreamQualityPreset::FullHd60
        );
        assert_eq!(
            StreamQualityPreset::from_str("full-hd-60").expect("full-hd-60"),
            StreamQualityPreset::FullHd60
        );
        assert_eq!(
            StreamQualityPreset::from_str("FullHd30").expect("FullHd30"),
            StreamQualityPreset::FullHd30
        );
        assert_eq!(
            StreamQualityPreset::from_str("720p").expect("720p"),
            StreamQualityPreset::Hd60
        );
        assert_eq!(
            StreamQualityPreset::from_str("HD60").expect("HD60"),
            StreamQualityPreset::Hd60
        );

        let err = StreamQualityPreset::from_str("4k120").expect_err("invalid preset");
        assert_eq!(err.input(), "4k120");
        assert!(err.to_string().contains("1080p60"));

        // Exact canvas & fps invariants
        assert_eq!(StreamQualityPreset::Auto.canvas_dimensions(), (1920, 1080));
        assert_eq!(StreamQualityPreset::Auto.target_fps(), 60);
        assert_eq!(
            StreamQualityPreset::FullHd60.canvas_dimensions(),
            (1920, 1080)
        );
        assert_eq!(StreamQualityPreset::FullHd60.target_fps(), 60);
        assert_eq!(
            StreamQualityPreset::FullHd30.canvas_dimensions(),
            (1920, 1080)
        );
        assert_eq!(StreamQualityPreset::FullHd30.target_fps(), 30);
        assert_eq!(StreamQualityPreset::Hd60.canvas_dimensions(), (1280, 720));
        assert_eq!(StreamQualityPreset::Hd60.target_fps(), 60);
    }

    #[test]
    fn test_steady_state_converges_cleanly_to_ceiling_without_oscillation() {
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
        let initial = StreamQualityPreset::Auto.initial_bitrate_bps();
        let max_bps = StreamQualityPreset::Auto.max_bitrate_bps();
        assert_eq!(abr.current_bitrate_bps(), initial);
        assert_eq!(abr.adjustments_count(), 0);

        // First 2 seconds stay steady at initial bitrate (inside stable_window_ns = 3s)
        assert_eq!(abr.observe(0, &healthy_sample(0)), None);
        assert_eq!(abr.observe(SEC, &healthy_sample(1)), None);
        assert_eq!(abr.observe(2 * SEC, &healthy_sample(2)), None);
        assert_eq!(abr.current_bitrate_bps(), initial);
        assert_eq!(abr.congestion_level(), CongestionLevel::None);

        // Over sustained healthy operation, bitrate probes monotonically up to max_bps and locks
        let mut prev = initial;
        for sec in 3..=40u64 {
            if let Some(next) = abr.observe(sec * SEC, &healthy_sample(sec)) {
                assert!(next > prev, "steady-state probe must only increase");
                assert!(next <= max_bps);
                prev = next;
            }
        }
        assert_eq!(abr.current_bitrate_bps(), max_bps);

        // Once at ceiling, 60 more seconds of steady state must emit zero further adjustments
        let count_at_ceiling = abr.adjustments_count();
        for sec in 41..=100u64 {
            assert_eq!(abr.observe(sec * SEC, &healthy_sample(sec)), None);
        }
        assert_eq!(abr.adjustments_count(), count_at_ceiling);
        assert_eq!(abr.state().current_bitrate_bps, max_bps);
        assert_eq!(abr.state().target_bitrate_bps, max_bps);
        assert_eq!(abr.state().congestion_level, CongestionLevel::None);
    }

    #[test]
    fn test_wifi_congestion_drop_across_rtt_loss_queue_and_rssi_signals() {
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
        // Prime healthy baseline RTT = 8 ms
        assert_eq!(abr.observe(0, &healthy_sample(0)), None);
        assert_eq!(abr.observe(SEC, &healthy_sample(1)), None);

        // 1. Severe RTT spike (120 ms) triggers immediate AIMD multiplicative step-down (0.65x)
        let mut spike = healthy_sample(2);
        spike.rtt_us = Some(120_000);
        let after_spike = abr
            .observe(2 * SEC, &spike)
            .expect("severe RTT spike must step down immediately");
        assert_eq!(after_spike, (14_000_000u64 * 650 / 1_000) as u32);
        assert_eq!(abr.congestion_level(), CongestionLevel::Severe);
        assert_eq!(abr.adjustments_count(), 1);

        // 2. Packet loss / NACK burst + retransmits after step-down cooldown (2s > 1.5s)
        let mut lossy = healthy_sample(4);
        lossy.transport.audio_nacks_received = 20;
        lossy.transport.audio_retransmits_sent = 20;
        let after_loss = abr
            .observe(4 * SEC, &lossy)
            .expect("severe NACK/retransmit burst must step down");
        assert!(after_loss < after_spike);
        assert_eq!(abr.congestion_level(), CongestionLevel::Severe);

        // 3. Send-queue backpressure (14/16 = 87.5% full) + dropped frames
        let mut backpressure = lossy;
        backpressure.transport.audio_packets_sent += 125;
        backpressure.dropped_video_frames = 4;
        backpressure.send_queue_depth = 14;
        backpressure.send_queue_capacity = 16;
        let after_bp = abr
            .observe(6 * SEC, &backpressure)
            .expect("send-queue backpressure must step down");
        assert!(after_bp < after_loss);

        // 4. Sustained weak Wi-Fi RSSI (-77 dBm, Moderate -> 2 hysteresis samples) steps down further
        let mut poor_wifi = backpressure;
        poor_wifi.transport.audio_packets_sent += 125;
        poor_wifi.send_queue_depth = 1;
        poor_wifi.wifi_signal_dbm = Some(-77);
        poor_wifi.wifi_link_quality = Some(22);
        // Sample 1: hysteresis holds current bitrate, updates target_bitrate_bps
        assert_eq!(abr.observe(8 * SEC, &poor_wifi), None);
        assert_eq!(abr.congestion_level(), CongestionLevel::Moderate);
        assert!(abr.target_bitrate_bps() < abr.current_bitrate_bps());

        // Sample 2: confirmed moderate Wi-Fi degradation steps down
        poor_wifi.transport.audio_packets_sent += 125;
        let after_wifi = abr
            .observe(9 * SEC, &poor_wifi)
            .expect("confirmed poor Wi-Fi RSSI must step down");
        assert!(after_wifi < after_bp);
        assert!(after_wifi >= StreamQualityPreset::Auto.min_bitrate_bps());
    }

    #[test]
    fn test_recovery_ramp_after_congestion_is_smooth_and_respects_bounds() {
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Hd60);
        let min_bps = StreamQualityPreset::Hd60.min_bitrate_bps();
        let max_bps = StreamQualityPreset::Hd60.max_bitrate_bps();

        assert_eq!(abr.observe(0, &healthy_sample(0)), None);

        // Drive bitrate down to the floor via repeated severe congestion pulses
        let mut last_bad_ns = 0u64;
        for i in 1..=10u64 {
            last_bad_ns = i * 2 * SEC;
            let mut bad = healthy_sample(i * 2);
            bad.rtt_us = Some(150_000);
            let _ = abr.observe(last_bad_ns, &bad);
        }
        assert_eq!(abr.current_bitrate_bps(), min_bps);

        // Now link recovers completely starting 1s after the last congestion pulse:
        // must NOT ramp during recovery_cooldown_ns (4s) or stable_window_ns (3s).
        for dt in [SEC, 2 * SEC, 3 * SEC] {
            let now = last_bad_ns + dt;
            let mut ok = healthy_sample(now / SEC);
            ok.rtt_us = Some(7_000);
            assert_eq!(
                abr.observe(now, &ok),
                None,
                "must hold steady during recovery cooldown at dt={}s",
                dt / SEC
            );
        }

        // Continue healthy observations across 80 seconds: verify smooth monotonic ramp to max_bps
        let mut ramp_steps = Vec::new();
        let mut prev = abr.current_bitrate_bps();
        for s in 4..=80u64 {
            let now = last_bad_ns + s * SEC;
            let ok = healthy_sample(now / SEC);
            if let Some(next) = abr.observe(now, &ok) {
                assert!(next > prev);
                assert!(next <= max_bps);
                // Ensure no sudden jump from min to max in a single step
                assert!(next - prev < (max_bps - min_bps) / 2);
                ramp_steps.push(next);
                prev = next;
            }
        }
        assert!(
            ramp_steps.len() >= 4,
            "expected multi-step smooth ramp, got {ramp_steps:?}"
        );
        assert_eq!(abr.current_bitrate_bps(), max_bps);
    }

    #[test]
    fn test_cooldown_and_hysteresis_prevent_oscillation() {
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::FullHd60);
        assert_eq!(abr.observe(0, &healthy_sample(0)), None);

        // Single moderate latency sample (60 ms) followed by healthy sample must NOT step down
        let mut mod_sample = healthy_sample(1);
        mod_sample.rtt_us = Some(60_000);
        assert_eq!(abr.observe(SEC, &mod_sample), None);
        assert_eq!(abr.current_bitrate_bps(), 14_000_000);
        assert_eq!(abr.adjustments_count(), 0);

        // Healthy sample resets consecutive moderate counter
        assert_eq!(abr.observe(2 * SEC, &healthy_sample(2)), None);
        assert_eq!(abr.observe(3 * SEC, &mod_sample), None);
        assert_eq!(
            abr.adjustments_count(),
            0,
            "isolated single moderate glitches must be absorbed by hysteresis"
        );

        // Two consecutive moderate samples DO trigger a step-down
        let stepped = abr
            .observe(4 * SEC, &mod_sample)
            .expect("second consecutive moderate sample steps down");
        assert!(stepped < 14_000_000);
        assert_eq!(abr.adjustments_count(), 1);

        // Immediate severe spike within step_down_cooldown_ns (0.5s < 1.5s) is rate-limited
        let mut sev = healthy_sample(5);
        sev.rtt_us = Some(180_000);
        assert_eq!(
            abr.observe(4 * SEC + 500_000_000, &sev),
            None,
            "cooldown must suppress rapid back-to-back drops"
        );
        assert_eq!(abr.current_bitrate_bps(), stepped);

        // Once cooldown elapses (4s + 1.5s = 5.5s), severe spike applies cleanly
        let stepped2 = abr
            .observe(5 * SEC + 500_000_000, &sev)
            .expect("post-cooldown severe spike steps down");
        assert!(stepped2 < stepped);

        // Mild congestion (weak Wi-Fi -70 dBm with normal RTT) holds steady without stepping down OR up
        let mut mild = healthy_sample(10);
        mild.rtt_us = Some(12_000);
        mild.wifi_signal_dbm = Some(-70);
        for s in 10..=25u64 {
            mild.transport.audio_packets_sent = s * 125;
            assert_eq!(
                abr.observe(s * SEC, &mild),
                None,
                "mild band must hold steady without oscillating"
            );
            assert_eq!(abr.congestion_level(), CongestionLevel::Mild);
        }
        assert_eq!(abr.current_bitrate_bps(), stepped2);
    }

    #[test]
    fn test_preset_switches_clamp_and_update_state_cleanly() {
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::FullHd60);
        assert_eq!(abr.current_bitrate_bps(), 14_000_000);

        // No-op when switching to same preset
        assert_eq!(abr.set_preset(StreamQualityPreset::FullHd60), None);
        assert_eq!(abr.adjustments_count(), 0);

        // Switch FullHd60 (14 Mbps) -> Hd60 (7.5 Mbps)
        let hd = abr
            .set_preset(StreamQualityPreset::Hd60)
            .expect("Hd60 changes bitrate");
        assert_eq!(hd, StreamQualityPreset::Hd60.initial_bitrate_bps());
        assert_eq!(abr.preset(), StreamQualityPreset::Hd60);
        assert_eq!(abr.adjustments_count(), 1);

        // Switch Hd60 (7.5 Mbps) -> FullHd30 (8 Mbps)
        let fhd30 = abr
            .set_preset(StreamQualityPreset::FullHd30)
            .expect("FullHd30 changes bitrate");
        assert_eq!(fhd30, StreamQualityPreset::FullHd30.initial_bitrate_bps());
        assert_eq!(abr.adjustments_count(), 2);

        // Switch FullHd30 (8 Mbps) -> Auto (14 Mbps)
        let auto = abr
            .set_preset(StreamQualityPreset::Auto)
            .expect("Auto changes bitrate");
        assert_eq!(auto, StreamQualityPreset::Auto.initial_bitrate_bps());

        // Auto (14 Mbps) -> FullHd60 (14 Mbps) keeps same bitrate -> returns None
        assert_eq!(abr.set_preset(StreamQualityPreset::FullHd60), None);
        assert_eq!(abr.preset(), StreamQualityPreset::FullHd60);

        // Snapshot serializes cleanly
        let snap = abr.state();
        let json = serde_json::to_string(&snap).expect("serialize state");
        let parsed: AdaptiveBitrateState = serde_json::from_str(&json).expect("deserialize state");
        assert_eq!(parsed, snap);

        for level in [
            CongestionLevel::None,
            CongestionLevel::Mild,
            CongestionLevel::Moderate,
            CongestionLevel::Severe,
        ] {
            assert_eq!(CongestionLevel::from_u8(level.as_u8()), level);
            assert!(!level.to_string().is_empty());
        }
        assert_eq!(CongestionLevel::from_u8(99), CongestionLevel::Severe);
    }

    #[test]
    fn test_edge_cases_non_monotonic_clock_counter_reset_and_transport_only_helper() {
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);

        // Observe using `observe_transport_stats` convenience helper (write latency = 120 ms)
        let stats_high_lat = SinkTransportStats {
            video_frames_sent: 60,
            video_keyframes_sent: 1,
            video_bytes_sent: 1_000_000,
            audio_packets_sent: 125,
            audio_nacks_received: 0,
            audio_retransmits_sent: 0,
            avg_write_latency_us: 120_000,
            heartbeats_sent: 1,
        };
        let dropped = abr
            .observe_transport_stats(10 * SEC, &stats_high_lat)
            .expect("high write latency triggers step-down");
        assert!(dropped < 14_000_000);

        // Non-monotonic timestamp going backwards must never panic or bypass cooldown
        assert_eq!(abr.observe_transport_stats(2 * SEC, &stats_high_lat), None);

        // Counter wrap / reconnect reset to 0 must not underflow
        let reset_stats = SinkTransportStats {
            avg_write_latency_us: 5_000,
            ..Default::default()
        };
        assert_eq!(abr.observe_transport_stats(12 * SEC, &reset_stats), None);
        assert_eq!(abr.congestion_level(), CongestionLevel::None);

        // Zero Wi-Fi signal (Ethernet / unset) must not trigger false Wi-Fi congestion
        let ethernet_sample = AdaptiveBitrateSample {
            transport: reset_stats,
            rtt_us: Some(5_000),
            wifi_signal_dbm: Some(0),
            wifi_link_quality: Some(0),
            dropped_video_frames: 0,
            send_queue_depth: 0,
            send_queue_capacity: 0,
        };
        assert_eq!(abr.observe(13 * SEC, &ethernet_sample), None);
        assert_eq!(abr.congestion_level(), CongestionLevel::None);

        // Relative RTT spike (2.5x baseline: 10 ms -> 30 ms >= mild 25 ms) detects Moderate
        abr.reset();
        assert_eq!(abr.current_bitrate_bps(), 14_000_000);
        let mut base_sample = healthy_sample(0);
        base_sample.rtt_us = Some(10_000);
        base_sample.transport.avg_write_latency_us = 10_000;
        assert_eq!(abr.observe(0, &base_sample), None);

        let mut rel_spike = healthy_sample(1);
        rel_spike.rtt_us = Some(30_000); // 3x baseline (>= 2.0x) and >= 25 ms mild threshold
        rel_spike.transport.avg_write_latency_us = 30_000;
        assert_eq!(abr.observe(SEC, &rel_spike), None); // hysteresis sample 1
        assert_eq!(abr.congestion_level(), CongestionLevel::Moderate);
        let after_rel = abr
            .observe(2 * SEC, &rel_spike)
            .expect("second relative RTT spike confirms Moderate step-down");
        assert!(after_rel < 14_000_000);

        // `sync_baseline` absorbs pre-existing historical NACKs/drops cleanly
        let mut mid_stream = AdaptiveBitrateController::new(StreamQualityPreset::FullHd30);
        let mut historical = healthy_sample(100);
        historical.transport.audio_nacks_received = 500;
        historical.dropped_video_frames = 40;
        mid_stream.sync_baseline(100 * SEC, &historical);
        let mut next = historical;
        next.transport.audio_packets_sent += 125;
        assert_eq!(mid_stream.observe(101 * SEC, &next), None);
        assert_eq!(mid_stream.congestion_level(), CongestionLevel::None);
    }

    #[test]
    fn test_single_isolated_nack_at_4hz_and_low_packet_counts_stays_mild() {
        const TICK_4HZ: u64 = 250_000_000;

        // Across low packet counts (resume/startup) and 4 Hz polling (~31 pkts @ 44.1 kHz),
        // an isolated single NACK (delta_loss == 1) must ALWAYS classify as Mild and never drop bitrate.
        for delta_pkts in [0u64, 1, 5, 10, 20, 31, 34, 49, 50, 125] {
            let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
            let initial = abr.current_bitrate_bps();
            let base = healthy_sample(1);
            assert_eq!(abr.observe(TICK_4HZ, &base), None);

            let mut one_nack = base;
            one_nack.transport.audio_packets_sent += delta_pkts;
            one_nack.transport.audio_nacks_received += 1;
            assert_eq!(
                abr.observe(2 * TICK_4HZ, &one_nack),
                None,
                "single NACK with delta_audio_pkts={delta_pkts} must not step down"
            );
            assert_eq!(
                abr.congestion_level(),
                CongestionLevel::Mild,
                "single NACK with delta_audio_pkts={delta_pkts} must classify as Mild"
            );
            assert_eq!(abr.current_bitrate_bps(), initial);
            assert_eq!(abr.adjustments_count(), 0);
        }

        // At 4 Hz polling (31 pkts/tick): 2 NACKs classify as Moderate (absorbed by hysteresis on a
        // single tick, never Severe), while >= 3 NACKs (60 permille over 50-pkt floor) classify as Severe.
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
        let initial = abr.current_bitrate_bps();
        let mut sample = healthy_sample(1);
        assert_eq!(abr.observe(TICK_4HZ, &sample), None);

        sample.transport.audio_packets_sent += 31;
        sample.transport.audio_nacks_received += 2;
        assert_eq!(
            abr.observe(2 * TICK_4HZ, &sample),
            None,
            "isolated 2-NACK tick at 4 Hz must be Moderate (held by 2-sample hysteresis), not Severe"
        );
        assert_eq!(abr.congestion_level(), CongestionLevel::Moderate);
        assert_eq!(abr.current_bitrate_bps(), initial);

        // Next 4 Hz tick with 3 NACKs meets delta_loss >= 3 & >= severe_loss_permille -> Severe drop
        sample.transport.audio_packets_sent += 31;
        sample.transport.audio_nacks_received += 3;
        let dropped = abr
            .observe(3 * TICK_4HZ, &sample)
            .expect("3 NACKs in one 4 Hz tick must trigger Severe step-down");
        assert!(dropped < initial);
        assert_eq!(abr.congestion_level(), CongestionLevel::Severe);
    }

    #[test]
    fn test_sync_baseline_corrupted_rtt_saturating_ewma_and_queue_pct_clamp() {
        // 1. sync_baseline must ignore corrupted/congested RTT >= moderate_latency_us so it cannot
        //    poison baseline_rtt_us or cause overflow in subsequent classify_latency calls.
        let mut abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
        let mut corrupted = healthy_sample(1);
        corrupted.rtt_us = Some(u64::MAX);
        corrupted.transport.avg_write_latency_us = u64::MAX;
        abr.sync_baseline(SEC, &corrupted);
        assert_eq!(
            abr.baseline_rtt_us, None,
            "sync_baseline must not seed baseline_rtt_us from RTT >= moderate_latency_us"
        );

        // Subsequent healthy RTT seeds a clean baseline and huge RTT still classifies Severe safely.
        let mut ok = healthy_sample(2);
        ok.rtt_us = Some(10_000);
        ok.transport.avg_write_latency_us = 10_000;
        assert_eq!(abr.observe(2 * SEC, &ok), None);
        assert_eq!(abr.baseline_rtt_us, Some(10_000));

        let mut huge = healthy_sample(4);
        huge.rtt_us = Some(u64::MAX);
        let dropped = abr
            .observe(4 * SEC, &huge)
            .expect("huge corrupted RTT must trigger Severe without panic");
        assert!(dropped < StreamQualityPreset::Auto.initial_bitrate_bps());
        assert_eq!(abr.congestion_level(), CongestionLevel::Severe);
        assert_eq!(abr.baseline_rtt_us, Some(10_000));

        // 2. Even under extreme config where moderate_latency_us == u64::MAX, EWMA arithmetic
        //    in classify_latency must stay fully saturating with zero debug overflow panic.
        let extreme_cfg = AdaptiveBitrateConfig {
            mild_latency_us: u64::MAX - 2,
            moderate_latency_us: u64::MAX,
            severe_latency_us: u64::MAX,
            ..Default::default()
        };
        let mut extreme_abr =
            AdaptiveBitrateController::with_config(StreamQualityPreset::Auto, extreme_cfg);
        let mut near_max = healthy_sample(1);
        near_max.rtt_us = Some(u64::MAX - 10);
        near_max.transport.avg_write_latency_us = u64::MAX - 10;
        extreme_abr.sync_baseline(SEC, &near_max);
        assert_eq!(extreme_abr.baseline_rtt_us, Some(u64::MAX - 10));

        // Exercises both EWMA branches (eff <= base and base < eff < moderate_latency_us) near u64::MAX
        near_max.rtt_us = Some(u64::MAX - 20);
        near_max.transport.avg_write_latency_us = u64::MAX - 20;
        let _ = extreme_abr.observe(2 * SEC, &near_max);
        near_max.rtt_us = Some(u64::MAX - 5);
        near_max.transport.avg_write_latency_us = u64::MAX - 5;
        let _ = extreme_abr.observe(3 * SEC, &near_max);
        assert!(extreme_abr.baseline_rtt_us.is_some());

        // 3. Queue occupancy > 100% (specifically depth = 42_949_673, cap = 1 where depth*100
        //    would wrap past u32::MAX to 4 if cast without `.min(100)`) must clamp to 100% -> Severe.
        let mut q_abr = AdaptiveBitrateController::new(StreamQualityPreset::Auto);
        let mut overflow_q = healthy_sample(1);
        overflow_q.send_queue_depth = 42_949_673;
        overflow_q.send_queue_capacity = 1;
        let q_drop = q_abr
            .observe(SEC, &overflow_q)
            .expect("over-capacity queue must clamp to 100% and classify Severe");
        assert!(q_drop < StreamQualityPreset::Auto.initial_bitrate_bps());
        assert_eq!(q_abr.congestion_level(), CongestionLevel::Severe);
    }
}
