// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! AirPlay 2 unprivileged NTP (`0xD2`/`0xD3`/`0xD4`) and PTP (`0xD7`) clock synchronization.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::airplay2::audio::{AudioFramer, ALAC_SAMPLE_RATE};
use crate::airplay2::ntp::{ips_match, MAX_NTP_RESPONSES_PER_SEC};
use crate::error::CoreError;
use crate::sans_io::{TimestampNs, TimingMode};

/// AirPlay 2 PTP `TimeAnnounce` payload type (`0xD7` / `215`).
pub const PTP_PAYLOAD_TYPE: u8 = 0xD7;
/// AirPlay 2 NTP `TimeAnnounce` payload type (`0xD4` / `212`).
pub const NTP_PAYLOAD_TYPE: u8 = 0xD4;
/// AirPlay 2 NTP timing request payload type (`0xD2` / `210` or unmasked `0x52` / `82`).
pub const NTP_TIMING_REQ_PAYLOAD_TYPE: u8 = 0xD2;
/// AirPlay 2 NTP timing response payload type (`0xD3` / `211`).
pub const NTP_TIMING_RESP_PAYLOAD_TYPE: u8 = 0xD3;
/// Exact wire length of an AirPlay 2 NTP timing request/response UDP datagram (`32` bytes).
pub const NTP_TIMING_PACKET_LEN: usize = 32;
/// Exact wire length of an AirPlay 2 PTP `TimeAnnounce` UDP datagram (`28` bytes).
pub const PTP_SYNC_PACKET_LEN: usize = 28;
/// Exact wire length of an AirPlay 2 NTP `TimeAnnounce` UDP datagram (`20` bytes).
pub const NTP_SYNC_PACKET_LEN: usize = 20;
/// Initial header sequence/length word (`0x0007`) in `0x90` AirPlay 2 `TimeAnnounce` packets.
pub const PTP_SYNC_FIRST_SEQ_WORD: u16 = 0x0007;
/// Periodic header sequence/length word (`0x0004`) in `0x80` AirPlay 2 `TimeAnnounce` packets.
pub const PTP_SYNC_SEQ_WORD: u16 = 0x0004;
/// Default periodic `TimeAnnounce` interval (`1000 ms`).
pub const DEFAULT_PTP_SYNC_INTERVAL: Duration = Duration::from_millis(1000);
/// Default periodic `TimeAnnounce` interval in nanoseconds (`1,000,000,000 ns`).
pub const SYNC_INTERVAL_NS: TimestampNs = 1_000_000_000;
/// Legacy PTP probe constant (`1500 ms`) retained for public API compatibility; negotiated
/// `"timingProtocol": "PTP"` sessions (`SupportsClockPortMatchingOverride: true`) emit `28`-byte
/// `0xD7` `TimeAnnounce` packets continuously even when `ClockID == 0` (`tvOS 27.2+`).
pub const PTP_PROBE_TIMEOUT_NS: TimestampNs = 1_500_000_000;
/// Low-latency AirPlay 2 playout lead at `44.1 kHz` (`4410` samples = `100.0 ms`).
pub const LOW_LATENCY_PLAYOUT_LEAD_SAMPLES: u32 = 4410;
/// Low-latency AirPlay 2 playout lead at `48.0 kHz` (`4800` samples = `100.0 ms`).
pub const LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K: u32 = 4800;
/// Minimum AirPlay 2 Audio-Only (`usingScreen = false`) playout lead floor in milliseconds
/// (`300 ms`), ensuring ample jitter, PipeWire quantum, and NACK headroom even when a receiver
/// omits `arrivalToRenderLatencyMs`.
pub const AUDIO_ONLY_PLAYOUT_LEAD_FLOOR_MS: u32 = 300;
/// Minimum positive playout margin in milliseconds above receiver-advertised
/// `arrivalToRenderLatencyMs` in `AudioOnly` mode (`200 ms`; e.g., `108 ms + 200 ms = 308 ms` on
/// `tvOS` Apple TV vs `70 ms` HomePod -> `300 ms` floor).
pub const AUDIO_ONLY_RENDER_LATENCY_MARGIN_MS: u32 = 200;
/// Minimum positive playout margin in milliseconds above receiver-advertised
/// `arrivalToRenderLatencyMs` in `VideoAndAudio` screen-mirroring mode (`70 ms`, preserving exact
/// `100.0 ms` low-latency lip-sync when `arrivalToRenderLatencyMs <= 30 ms` such as Apple TV's
/// `27 ms` screen-mirroring pipeline).
pub const MIRROR_RENDER_LATENCY_MARGIN_MS: u32 = 70;
/// Upper cap on dynamic playout lead in milliseconds (`750 ms`), staying safely inside Feature 59
/// `latencyMax` (`850 ms`) so packets are never dropped as too early.
pub const MAX_DYNAMIC_PLAYOUT_LEAD_MS: u32 = 750;

/// Computes the safe `TimeAnnounce` (`0xD4`/`0xD7`) playout lead in audio samples for the
/// negotiated `sample_rate`, session topology (`is_audio_only`), and optional Phase 2 Audio `SETUP`
/// `arrivalToRenderLatencyMs`.
///
/// In `VideoAndAudio` screen-mirroring mode on receivers with `arrivalToRenderLatencyMs <= 30 ms`
/// (such as Apple TV's `27 ms` low-latency screen mode), returns the exact `100.0 ms` (`sr / 10`)
/// lip-sync lead. In `AudioOnly` mode (`usingScreen = false`), where Apple TV switches to its
/// `108 ms` HDMI/Wireless Audio Sync render pipeline (or higher on eARC/AVRs), ensures at least
/// `max(300 ms, arrivalToRenderLatencyMs + 200 ms)` (clamped to `<= 750 ms`) so audio packets
/// never arrive past the receiver's hardware render deadline.
pub const fn compute_playout_lead_samples(
    sample_rate: u32,
    is_audio_only: bool,
    arrival_to_render_latency_ms: Option<u32>,
) -> u32 {
    let sr = if sample_rate == 0 {
        ALAC_SAMPLE_RATE
    } else {
        sample_rate
    };
    let base_ms: u32 = if is_audio_only {
        AUDIO_ONLY_PLAYOUT_LEAD_FLOOR_MS
    } else {
        100
    };
    let render_required_ms: u32 = match arrival_to_render_latency_ms {
        Some(render_ms) => {
            let margin = if is_audio_only {
                AUDIO_ONLY_RENDER_LATENCY_MARGIN_MS
            } else {
                MIRROR_RENDER_LATENCY_MARGIN_MS
            };
            render_ms.saturating_add(margin)
        }
        None => 0,
    };
    let target_ms = if render_required_ms > base_ms {
        render_required_ms
    } else {
        base_ms
    };
    let clamped_ms = if target_ms > MAX_DYNAMIC_PLAYOUT_LEAD_MS {
        MAX_DYNAMIC_PLAYOUT_LEAD_MS
    } else {
        target_ms
    };
    (((sr as u64) * (clamped_ms as u64)) / 1000) as u32
}
/// Standard NTP epoch offset from Unix epoch (Jan 1 1900 -> Jan 1 1970).
pub const NTP_EPOCH_OFFSET_SECS: u64 = 2_208_988_800;
/// Positive boot-relative offset (`1,000 s`) used for unanchored / `sender_master` timelines so
/// timestamps start well above `0` and never risk `u64` underflow against `100 ms` playout lead.
pub const SENDER_BOOT_OFFSET_SECS: u64 = 1_000;

/// Fixed-point attosecond scale (`10^9` attoseconds = `1 ns`) for truncation-free `TimingClock` math.
const FNS_PER_NS: u128 = 1_000_000_000;
/// Fixed-point attoseconds per second (`10^18` attoseconds = `1 s`).
const FNS_PER_SEC: u128 = 1_000_000_000_000_000_000;
/// Maximum learned quartz crystal frequency offset (`±350,000 ppb` = `±350 ppm`).
const MAX_SERVO_FREQ_PPB: i64 = 350_000;
/// Maximum proportional phase-slewing term during initial acquisition (`±150,000 ppb` = `±150 ppm`).
const MAX_SERVO_PROP_PPB: i64 = 150_000;
/// Maximum proportional phase-slewing term once locked (`±25,000 ppb` = `±25 ppm`), preventing
/// asymmetric Wi-Fi HLS/DASH segment download bursts from whipping `ptp_nanos` rate back and forth.
const MAX_LOCKED_SERVO_PROP_PPB: i64 = 25_000;
/// Maximum combined disciplined clock rate adjustment (`±500,000 ppb` = `±500 ppm`).
const MAX_SERVO_EFFECTIVE_PPB: i64 = 500_000;
/// Minimum spacing (`250 ms`) between timestamped PI servo updates so startup `SETUP` bursts do not over-weight.
const MIN_SERVO_UPDATE_DT_NS: u64 = 250_000_000;
/// Minimum baseline (`4.0 s`) from initial anchor before integrating `freq_ppb`, preventing
/// `1 ms` integer-ms timestamp quantization and multi-step cipher-reprobe handshakes from
/// polluting steady-state crystal frequency `freq_ppb`.
const MIN_SERVO_FREQ_BASELINE_NS: u64 = 4_000_000_000;
/// Minimum real-time span (`8.0 s`) across `>= 4` post-baseline timestamped updates required to
/// confirm a true hardware crystal skew (`has_confirmed_freq_lock`).
const MIN_CONFIRMED_FREQ_SPAN_NS: u64 = 8_000_000_000;
/// Prolonged timestamp blackout threshold (`16.0 s` without any `X-Apple-RequestReceivedTimestamp`)
/// after which an unconfirmed `< 8 s`-span `freq_ppb` nudge is decayed back to `0` (while never
/// disturbing intermittent `2–14 s` header drops or confirmed multi-minute crystal locks).
const UNCONFIRMED_FREQ_BLACKOUT_NS: u64 = 16_000_000_000;
/// Bounded horizon (`4.0 s` = `2` `/feedback` intervals) over which an unrefreshed proportional
/// phase-slew term (`p_term_ppb`) applies before coasting at `freq_ppb` with exact $C^0$
/// phase continuity.
const MAX_PROP_SLEW_HORIZON_NS: u64 = 4_000_000_000;
/// Tight asymmetric Wi-Fi RTT spike margin (`+5.0 ms` above windowed `min_rtt_ns`) rejected as
/// outlier so browser HLS/DASH video segment downloads (`8–60 ms` downlink queueing on `3.8 ms`
/// Wi-Fi LANs) never corrupt `TimingClock`'s learned crystal frequency.
const SERVO_RTT_OUTLIER_MARGIN_NS: u64 = 5_000_000;
/// Consecutive rejected RTT samples (`30 * 2s = 60 s`) required before re-adopting a sustained
/// higher baseline RTT after a mesh AP band roam.
const SERVO_ROAM_READOPT_STREAK: u8 = 30;
/// Upward drift rate (`25,000 ns/s` = `25 us/s` = `1.5 ms/min`) on `min_rtt_ns` to adapt smoothly
/// across gradual distance/SNR changes without inflating during multi-second HLS segment bursts.
const SERVO_MIN_RTT_DECAY_NS_PER_SEC: u64 = 25_000;
/// Number of clean near-minimum-RTT `/feedback` updates (`45 * 2s = 90 s`, or `>= 18` clean
/// updates across `>= 90 s` when probing via `4.0 s` `OPTIONS *`) before shifting from
/// Gear 1 fast crystal acquisition ($\omega_n \approx 0.072\text{ rad/s}$) to Gear 2 ultra-low-noise
/// quartz tracking ($\omega_n = 0.01\text{ rad/s}$).
const SERVO_LOCK_CLEAN_SAMPLES: u32 = 45;
/// Phase error bound (`2.5 ms`) within which Gear 2 ultra-gentle tracking remains engaged.
const SERVO_LOCK_ERR_BOUND_NS: i128 = 2_500_000;
/// Receiver clock epoch jump threshold (`2.0 s`) triggering a forward-only re-anchor.
const SERVO_EPOCH_REANCHOR_NS: i128 = 2_000_000_000;

/// Fixed-point micro-sample scale (`10^6` micro-samples = `1` audio sample) for `RtpPhaseLockTracker`.
const RTP_SUB_SCALE: i128 = 1_000_000;
/// Baseline maximum learned RTP-vs-PTP crystal skew (`±14.0 samples/s` = `±317.5 ppm` at `44.1 kHz`).
const BASE_MAX_RTP_FREQ_OFFSET_FP_44K1: i128 = 14_000_000;
/// Baseline maximum proportional RTP phase-lock slew (`±6.0 samples/s` at `44.1 kHz`).
const BASE_MAX_RTP_PROP_SLEW_FP_44K1: i128 = 6_000_000;
/// Maximum total RTP-vs-PTP slew at `44.1 kHz` (`±14.5 samples/s` -> `<= 15` samples/s step).
const MAX_RTP_TOTAL_SLEW_FP_44K1: i128 = 14_500_000;
/// Maximum total RTP-vs-PTP slew at `48.0 kHz` (`±15.5 samples/s` -> `<= 16` samples/s step).
const MAX_RTP_TOTAL_SLEW_FP_48K: i128 = 15_500_000;

/// Converts a [`Duration`] into a 64-bit Q32.32 compact AirPlay/NTP timestamp.
pub fn compact_timestamp(d: Duration) -> u64 {
    let secs = d.as_secs();
    let nanos = d.subsec_nanos() as u64;
    (secs << 32) | ((nanos << 32) / 1_000_000_000)
}

/// Converts a nanosecond duration into a 64-bit Q32.32 compact AirPlay/NTP timestamp.
pub fn compact_timestamp_from_ns(ns: u64) -> u64 {
    let secs = ns / 1_000_000_000;
    let rem_ns = ns % 1_000_000_000;
    (secs << 32) | ((rem_ns << 32) / 1_000_000_000)
}

/// Converts a 64-bit Q32.32 compact timestamp into nanoseconds.
pub fn ptp_nanoseconds_from_compact(compact: u64) -> u64 {
    let secs = compact >> 32;
    let frac = compact & 0xFFFF_FFFF;
    secs.saturating_mul(1_000_000_000)
        .saturating_add((frac.saturating_mul(1_000_000_000)) >> 32)
}

#[inline]
fn compact_from_fns(fns: u128) -> u64 {
    let secs = (fns / FNS_PER_SEC).min(u64::MAX as u128) as u64;
    let rem_fns = fns % FNS_PER_SEC;
    let frac = ((rem_fns << 32) / FNS_PER_SEC) as u64;
    (secs << 32) | (frac & 0xFFFF_FFFF)
}

#[inline]
fn nanos_from_fns(fns: u128) -> u64 {
    ((fns.saturating_add(FNS_PER_NS / 2)) / FNS_PER_NS).min(u64::MAX as u128) as u64
}

struct ClockState {
    base_local_ns: TimestampNs,
    base_receiver_ns: u64,
    anchored: bool,
    anchor_local_ns: TimestampNs,
    last_ts_local_ns: TimestampNs,
    first_freq_ts_local_ns: Option<TimestampNs>,
    freq_samples: u32,
    servo_local_ns: TimestampNs,
    servo_ptp_fns: u128,
    freq_ppb: i64,
    p_term_ppb: i64,
    p_horizon_rem_ns: u64,
    max_observed_local_ns: TimestampNs,
    min_rtt_ns: Option<u64>,
    rejected_rtt_streak: u8,
    clean_samples: u32,
    last_ntp_was_anchored: bool,
    last_ntp: u64,
    last_video_was_anchored: bool,
    last_video_compact: u64,
    last_ptp: u64,
}

impl ClockState {
    #[inline]
    fn unanchored_boot_ns(&self, ts_ns: TimestampNs) -> u64 {
        let base_ns = if self.base_receiver_ns > 0 {
            self.base_receiver_ns
        } else {
            SENDER_BOOT_OFFSET_SECS * 1_000_000_000
        };
        base_ns.saturating_add(ts_ns.saturating_sub(self.base_local_ns))
    }
    #[inline]
    fn disciplined_fns_at(&self, local_ns: TimestampNs) -> u128 {
        let active_eff_ppb = (self.freq_ppb + self.p_term_ppb)
            .clamp(-MAX_SERVO_EFFECTIVE_PPB, MAX_SERVO_EFFECTIVE_PPB);
        let eff_rate_num = (1_000_000_000i64 + active_eff_ppb).max(500_000_000) as u128;
        let freq_rate_num = (1_000_000_000i64 + self.freq_ppb).max(500_000_000) as u128;
        if local_ns >= self.servo_local_ns {
            let dt = local_ns - self.servo_local_ns;
            if dt <= self.p_horizon_rem_ns || eff_rate_num == freq_rate_num {
                self.servo_ptp_fns
                    .saturating_add((dt as u128).saturating_mul(eff_rate_num))
            } else {
                let slew_fns = (self.p_horizon_rem_ns as u128).saturating_mul(eff_rate_num);
                let coast_fns =
                    ((dt - self.p_horizon_rem_ns) as u128).saturating_mul(freq_rate_num);
                self.servo_ptp_fns
                    .saturating_add(slew_fns)
                    .saturating_add(coast_fns)
            }
        } else {
            let back_rate_num = if self.p_horizon_rem_ns > 0 {
                eff_rate_num
            } else {
                freq_rate_num
            };
            let dt = (self.servo_local_ns - local_ns) as u128;
            self.servo_ptp_fns
                .saturating_sub(dt.saturating_mul(back_rate_num))
        }
    }

    #[inline]
    fn advance_checkpoint_to(&mut self, local_ns: TimestampNs) {
        self.max_observed_local_ns = self.max_observed_local_ns.max(local_ns);
        if !self.anchored || local_ns <= self.servo_local_ns {
            return;
        }
        let dt = local_ns - self.servo_local_ns;
        let cur_fns = self.disciplined_fns_at(local_ns);
        self.servo_ptp_fns = cur_fns;
        self.servo_local_ns = local_ns;
        self.p_horizon_rem_ns = self.p_horizon_rem_ns.saturating_sub(dt);
        if self.p_horizon_rem_ns == 0 {
            self.p_term_ppb = 0;
        }
    }

    #[inline]
    fn maybe_commit_expired_horizon(&mut self, now_ns: TimestampNs) {
        self.max_observed_local_ns = self.max_observed_local_ns.max(now_ns);
        if self.anchored && self.p_horizon_rem_ns > 0 {
            let horizon_end_ns = self.servo_local_ns.saturating_add(self.p_horizon_rem_ns);
            if now_ns >= horizon_end_ns.saturating_add(250_000_000) {
                self.advance_checkpoint_to(horizon_end_ns);
            }
        }
    }

    #[inline]
    fn has_confirmed_freq_lock(&self) -> bool {
        self.freq_samples >= 4
            && self.first_freq_ts_local_ns.is_some_and(|t0| {
                self.last_ts_local_ns.saturating_sub(t0) >= MIN_CONFIRMED_FREQ_SPAN_NS
            })
    }

    #[inline]
    fn instantaneous_effective_rate_ppb(&self) -> i64 {
        if !self.anchored {
            return 0;
        }
        let horizon_expired = self.p_horizon_rem_ns == 0
            || self.max_observed_local_ns
                >= self.servo_local_ns.saturating_add(self.p_horizon_rem_ns);
        if horizon_expired {
            self.freq_ppb
        } else {
            (self.freq_ppb + self.p_term_ppb)
                .clamp(-MAX_SERVO_EFFECTIVE_PPB, MAX_SERVO_EFFECTIVE_PPB)
        }
    }
}

/// Strictly monotonic, $C^0$-continuous presentation timeline disciplined to the Apple TV receiver's
/// hardware clock via `OPTIONS *`, `SETUP`, and periodic `POST /feedback` RTSP response headers
/// (`X-Apple-RequestReceivedTimestamp` + `X-Apple-ProcessingTime`).
///
/// Uses a windowed Min-RTT outlier filter + critically-damped 2nd-order PI frequency/phase servo in
/// attosecond (`10^-18 s`) fixed-point arithmetic so sender-vs-receiver quartz crystal drift
/// (`±20–150 ppm`) is tracked smoothly across multi-day sessions without ever stepping backwards.
pub struct TimingClock {
    timeline_id: AtomicU64,
    sender_master: AtomicBool,
    base_local: Instant,
    state: Mutex<ClockState>,
}

impl TimingClock {
    pub fn new(timeline_id: u64, base_receiver_ns: u64) -> Self {
        Self {
            timeline_id: AtomicU64::new(timeline_id),
            sender_master: AtomicBool::new(false),
            base_local: Instant::now(),
            state: Mutex::new(ClockState {
                base_local_ns: 0,
                base_receiver_ns,
                anchored: false,
                anchor_local_ns: 0,
                last_ts_local_ns: 0,
                first_freq_ts_local_ns: None,
                freq_samples: 0,
                servo_local_ns: 0,
                servo_ptp_fns: 0,
                freq_ppb: 0,
                p_term_ppb: 0,
                p_horizon_rem_ns: 0,
                max_observed_local_ns: 0,
                min_rtt_ns: None,
                rejected_rtt_streak: 0,
                clean_samples: 0,
                last_ntp_was_anchored: false,
                last_ntp: 0,
                last_video_was_anchored: false,
                last_video_compact: 0,
                last_ptp: 0,
            }),
        }
    }

    #[inline]
    fn wall_now_ns(&self) -> TimestampNs {
        self.base_local.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    /// Configures whether the sender is the authoritative `"NTP"` clock master (`true`) or
    /// disciplines its presentation timeline to receiver RTSP timestamps in `"PTP"` mode (`false`).
    pub fn set_sender_master(&self, master: bool) {
        if master {
            self.timeline_id.store(0, Ordering::Release);
        }
        let prev = self.sender_master.swap(master, Ordering::AcqRel);
        if prev != master {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if master {
                guard.anchored = false;
                guard.freq_ppb = 0;
                guard.p_term_ppb = 0;
                guard.p_horizon_rem_ns = 0;
            }
            guard.last_ntp_was_anchored = false;
            guard.last_ntp = 0;
            guard.last_video_was_anchored = false;
            guard.last_video_compact = 0;
            guard.last_ptp = 0;
        }
    }

    /// Returns `true` when operating as the unslewed `"timingProtocol": "NTP"` clock master.
    #[inline]
    pub fn is_sender_master(&self) -> bool {
        self.sender_master.load(Ordering::Acquire)
    }

    /// Returns the receiver's 64-bit PTP `ClockID` (`TimelineID`), or `0` in `"NTP"` master mode.
    pub fn timeline_id(&self) -> u64 {
        if self.is_sender_master() {
            return 0;
        }
        self.timeline_id.load(Ordering::Acquire)
    }

    /// Updates the receiver's 64-bit PTP `ClockID` (from Phase 1 `SETUP` or `eventPort`
    /// `updateTimingPeerInfo`). Ignored when operating as the `"NTP"` clock master.
    pub fn set_timeline_id(&self, id: u64) {
        if id != 0 && !self.is_sender_master() {
            self.timeline_id.store(id, Ordering::Release);
        }
    }

    /// Returns the servo's learned steady-state crystal frequency offset in parts-per-billion (`ppb`)
    /// relative to the sender's monotonic clock (`> 0` means receiver clock runs faster than sender).
    pub fn estimated_rate_ppb(&self) -> i64 {
        if self.is_sender_master() {
            return 0;
        }
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .freq_ppb
    }

    /// Returns the servo's instantaneous disciplined rate offset (`freq_ppb + active p_term`) in `ppb`.
    pub fn effective_rate_ppb(&self) -> i64 {
        if self.is_sender_master() {
            return 0;
        }
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .instantaneous_effective_rate_ppb()
    }

    /// Returns the current windowed minimum network RTT baseline in nanoseconds, if measured.
    pub fn min_rtt_ns(&self) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .min_rtt_ns
    }

    /// Pure `sans-I/O` receiver clock observation from RTSP response headers (`OPTIONS *`, `SETUP`,
    /// `RECORD`, `SET_PARAMETER`, and periodic 2-second `POST /feedback` responses).
    ///
    /// - When [`Self::is_sender_master`] is `true` (`"timingProtocol": "NTP"`), returns `false`
    ///   without modifying clock state so the sender's authoritative NTP clock is never slewed
    ///   against receiver RTSP headers (preventing dual-servo oscillation).
    /// - When `!anchored`, establishes the initial receiver epoch (`recv_ms + proc_ms + 0.5ms + rtt / 2`).
    /// - When already `anchored`, smoothly updates the $C^0$-continuous PI frequency/phase servo
    ///   without ever stepping phase backwards, rejecting asymmetric Wi-Fi RTT spikes via a slowly
    ///   adapting Min-RTT baseline.
    /// - When a response omits `X-Apple-RequestReceivedTimestamp` (e.g., receivers whose `POST /feedback`
    ///   replies omit timing headers), advances the $C^0$ checkpoint and proportional horizon without
    ///   clobbering `last_ts_local_ns`, so transient proportional slew (`p_term`) expires cleanly to `0`
    ///   while preserving inter-timestamp `dt` and learned crystal skew.
    pub fn observe_rtsp_headers_at(
        &self,
        headers: &BTreeMap<String, String>,
        req_tx_ns: Option<TimestampNs>,
        resp_rx_ns: TimestampNs,
    ) -> bool {
        if self.is_sender_master() {
            return false;
        }
        let parsed_recv_ms = headers
            .get("x-apple-requestreceivedtimestamp")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&ms| ms > 0);
        let Some(recv_ms) = parsed_recv_ms else {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.anchored {
                guard.advance_checkpoint_to(resp_rx_ns);
                if guard.freq_ppb != 0
                    && !guard.has_confirmed_freq_lock()
                    && resp_rx_ns.saturating_sub(guard.last_ts_local_ns)
                        >= UNCONFIRMED_FREQ_BLACKOUT_NS
                {
                    let next_f = guard.freq_ppb / 2;
                    guard.freq_ppb = if next_f == guard.freq_ppb { 0 } else { next_f };
                }
            }
            return false;
        };
        let proc_ms = headers
            .get("x-apple-processingtime")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);

        let proc_ns = proc_ms.saturating_mul(1_000_000);
        let net_rtt_ns = req_tx_ns
            .filter(|&tx| resp_rx_ns >= tx)
            .map(|tx| resp_rx_ns.saturating_sub(tx).saturating_sub(proc_ns));
        let half_rtt_ns = net_rtt_ns.unwrap_or(0) / 2;
        // Compensate the 0.5 ms mean truncation of integer-ms X-Apple-RequestReceivedTimestamp
        // when paired with a measured request RTT.
        let ms_midpoint_ns = if net_rtt_ns.is_some() { 500_000 } else { 0 };
        let meas_ptp_ns = recv_ms
            .saturating_add(proc_ms)
            .saturating_mul(1_000_000)
            .saturating_add(ms_midpoint_ns)
            .saturating_add(half_rtt_ns);
        let meas_fns = (meas_ptp_ns as u128).saturating_mul(FNS_PER_NS);

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.anchored {
            guard.anchored = true;
            guard.anchor_local_ns = resp_rx_ns;
            guard.last_ts_local_ns = resp_rx_ns;
            guard.first_freq_ts_local_ns = None;
            guard.freq_samples = 0;
            guard.servo_local_ns = resp_rx_ns;
            guard.servo_ptp_fns = meas_fns;
            guard.freq_ppb = 0;
            guard.p_term_ppb = 0;
            guard.p_horizon_rem_ns = 0;
            guard.max_observed_local_ns = resp_rx_ns;
            guard.min_rtt_ns = net_rtt_ns;
            guard.rejected_rtt_streak = 0;
            guard.clean_samples = 0;
            if !guard.last_ntp_was_anchored {
                guard.last_ntp = 0;
                guard.last_ntp_was_anchored = true;
            }
            if !guard.last_video_was_anchored {
                guard.last_video_compact = 0;
                guard.last_video_was_anchored = true;
            }
            return true;
        }

        guard.max_observed_local_ns = guard.max_observed_local_ns.max(resp_rx_ns);
        if resp_rx_ns <= guard.last_ts_local_ns || resp_rx_ns <= guard.servo_local_ns {
            return true;
        }
        let ts_dt_ns = resp_rx_ns - guard.last_ts_local_ns;
        if ts_dt_ns < MIN_SERVO_UPDATE_DT_NS {
            if let Some(rtt) = net_rtt_ns {
                guard.min_rtt_ns = Some(guard.min_rtt_ns.map_or(rtt, |m| m.min(rtt)));
            }
            return true;
        }

        // Advance checkpoint at previous rate first to guarantee exact C^0 phase continuity (0 ns jump).
        guard.advance_checkpoint_to(resp_rx_ns);
        let cur_fns = guard.servo_ptp_fns;
        guard.last_ts_local_ns = resp_rx_ns;

        // Windowed Min-RTT filter + RFC 5905 excess-RTT quality weighting:
        // - Reject asymmetric Wi-Fi HLS/DASH burst / retransmit spikes (> +5 ms above baseline)
        //   unless sustained for 60 s (`SERVO_ROAM_READOPT_STREAK = 30`) across a real AP roam.
        // - Attenuate residual mild queueing (`0..5 ms` above baseline) by `1 + excess_ms`.
        let mut quality_denom: i128 = 1;
        if let Some(rtt) = net_rtt_ns {
            let drifted_min = guard.min_rtt_ns.map(|prev_min| {
                prev_min.saturating_add(
                    ((ts_dt_ns as u128 * SERVO_MIN_RTT_DECAY_NS_PER_SEC as u128) / 1_000_000_000)
                        as u64,
                )
            });
            if let Some(ref_min) = drifted_min {
                if rtt > ref_min.saturating_add(SERVO_RTT_OUTLIER_MARGIN_NS)
                    && guard.rejected_rtt_streak < SERVO_ROAM_READOPT_STREAK
                {
                    guard.rejected_rtt_streak = guard.rejected_rtt_streak.saturating_add(1);
                    guard.p_term_ppb = (guard.p_term_ppb * 3) / 4;
                    if guard.p_term_ppb == 0 {
                        guard.p_horizon_rem_ns = 0;
                    }
                    return true;
                }
            }
            let new_min = if guard.rejected_rtt_streak >= SERVO_ROAM_READOPT_STREAK {
                rtt
            } else {
                drifted_min.map_or(rtt, |m| m.min(rtt))
            };
            let excess_rtt_ns = rtt.saturating_sub(new_min);
            quality_denom = 1 + (excess_rtt_ns / 1_000_000) as i128;
            if excess_rtt_ns <= 2_000_000 {
                guard.clean_samples = guard.clean_samples.saturating_add(1);
            }
            guard.min_rtt_ns = Some(new_min);
            guard.rejected_rtt_streak = 0;
        } else {
            guard.clean_samples = guard.clean_samples.saturating_add(1);
        }

        let err_ns = (meas_fns as i128 - cur_fns as i128) / (FNS_PER_NS as i128);
        if err_ns.abs() > SERVO_EPOCH_REANCHOR_NS {
            // Receiver rebooted or jumped timeline > 2s: forward-only re-anchor without backward jump.
            guard.servo_ptp_fns = cur_fns.max(meas_fns);
            guard.p_term_ppb = 0;
            guard.p_horizon_rem_ns = 0;
            guard.clean_samples = 0;
            return true;
        }

        // Two-gear critically-damped 2nd-order PI loop (zeta ~= 1.0):
        // - Gear 1 (initial crystal skew acquisition, < 90 s or |err| > 2.5 ms, omega_n ~= 0.072 rad/s):
        //     K_p = 0.14 s^-1 (7/50), K_i = 0.0052 s^-2 (1/192) (locks ±64–350 ppm skew in < 60 s,
        //     even when disciplined solely by 4.0 s in-session `OPTIONS *` probes).
        // - Gear 2 (locked steady-state tracking, >= 90 s & |err| <= 2.5 ms, omega_n = 0.01 rad/s):
        //     K_p = 0.02 s^-1, K_i = 0.0001 s^-2, |p_ppb| <= 25 ppm (52x quieter integrator,
        //     completely immune to browser HLS/DASH Wi-Fi burst asymmetry while tracking thermal drift).
        let dt_int_ns = ts_dt_ns.min(8_000_000_000) as i128;
        let elapsed_since_anchor_ns = resp_rx_ns.saturating_sub(guard.anchor_local_ns);
        let has_freq_baseline = elapsed_since_anchor_ns >= MIN_SERVO_FREQ_BASELINE_NS;
        let locked = (guard.clean_samples >= SERVO_LOCK_CLEAN_SAMPLES
            || (guard.clean_samples >= 18
                && guard.has_confirmed_freq_lock()
                && elapsed_since_anchor_ns >= 90_000_000_000))
            && err_ns.abs() <= SERVO_LOCK_ERR_BOUND_NS;
        let (raw_i_step_ppb, p_ppb) = if locked {
            let i_step = (err_ns * dt_int_ns) / (10_000_000_000_000 * quality_denom);
            let p_term = (err_ns / (50 * quality_denom)).clamp(
                -MAX_LOCKED_SERVO_PROP_PPB as i128,
                MAX_LOCKED_SERVO_PROP_PPB as i128,
            ) as i64;
            (i_step, p_term)
        } else {
            let i_step = (err_ns * dt_int_ns) / (192_000_000_000 * quality_denom);
            let p_term = ((err_ns * 7) / (50 * quality_denom))
                .clamp(-MAX_SERVO_PROP_PPB as i128, MAX_SERVO_PROP_PPB as i128)
                as i64;
            (i_step, p_term)
        };
        let i_step_ppb = if has_freq_baseline {
            if guard.first_freq_ts_local_ns.is_none() {
                guard.first_freq_ts_local_ns = Some(resp_rx_ns);
            }
            guard.freq_samples = guard.freq_samples.saturating_add(1);
            raw_i_step_ppb
        } else {
            0
        };
        guard.freq_ppb = (guard.freq_ppb as i128 + i_step_ppb)
            .clamp(-MAX_SERVO_FREQ_PPB as i128, MAX_SERVO_FREQ_PPB as i128)
            as i64;
        guard.p_term_ppb = p_ppb;
        guard.p_horizon_rem_ns = if p_ppb != 0 {
            MAX_PROP_SLEW_HORIZON_NS
        } else {
            0
        };
        true
    }

    /// Wall-clock wrapper around [`TimingClock::observe_rtsp_headers_at`] for synchronous RTSP clients.
    pub fn observe_rtsp_headers(
        &self,
        headers: &BTreeMap<String, String>,
        rtt: Option<Duration>,
    ) -> bool {
        let rx_ns = self.wall_now_ns();
        let tx_ns = rtt.map(|d| rx_ns.saturating_sub(d.as_nanos().min(u64::MAX as u128) as u64));
        self.observe_rtsp_headers_at(headers, tx_ns, rx_ns)
    }

    /// Pure `sans-I/O` anchor/discipline from Apple TV RTSP response headers at injected `now_ns`.
    pub fn anchor_from_headers_at(
        &self,
        headers: &BTreeMap<String, String>,
        now_ns: TimestampNs,
    ) -> bool {
        self.observe_rtsp_headers_at(headers, None, now_ns)
    }

    /// Anchors/disciplines the presentation timeline using Apple TV RTSP response headers.
    pub fn anchor_from_headers(&self, headers: &BTreeMap<String, String>) -> bool {
        self.observe_rtsp_headers(headers, None)
    }

    /// Returns whether the clock has been anchored to an Apple TV RTSP response.
    pub fn is_anchored(&self) -> bool {
        if self.is_sender_master() {
            return false;
        }
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .anchored
    }

    /// Pure `sans-I/O` strictly monotonic presentation timestamp in nanoseconds at `now_ns`.
    pub fn now_ptp_nanos_at(&self, now_ns: TimestampNs) -> u64 {
        let sender_master = self.is_sender_master();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let use_anchored = !sender_master && guard.anchored;
        let mut ns = if use_anchored {
            guard.maybe_commit_expired_horizon(now_ns);
            nanos_from_fns(guard.disciplined_fns_at(now_ns))
        } else if sender_master {
            guard.max_observed_local_ns = guard.max_observed_local_ns.max(now_ns);
            guard.unanchored_boot_ns(now_ns)
        } else {
            guard.max_observed_local_ns = guard.max_observed_local_ns.max(now_ns);
            let elapsed_ns = now_ns.saturating_sub(guard.base_local_ns);
            guard.base_receiver_ns.saturating_add(elapsed_ns)
        };
        if ns <= guard.last_ptp {
            ns = guard.last_ptp.saturating_add(1);
        }
        guard.last_ptp = ns;
        ns
    }

    /// Pure `sans-I/O` strictly monotonic 64-bit RFC 5905 `1900`-epoch Q32.32 compact NTP
    /// timestamp at `now_ns` (used exclusively for `0xD3` timing replies and `0xD4` `TimeAnnounce`).
    pub fn now_ntp_compact_at(&self, now_ns: TimestampNs) -> u64 {
        let sender_master = self.is_sender_master();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let use_anchored = !sender_master && guard.anchored;
        if use_anchored != guard.last_ntp_was_anchored {
            guard.last_ntp = 0;
            guard.last_ntp_was_anchored = use_anchored;
        }
        let mut ts = if use_anchored {
            guard.maybe_commit_expired_horizon(now_ns);
            (NTP_EPOCH_OFFSET_SECS << 32)
                .saturating_add(compact_from_fns(guard.disciplined_fns_at(now_ns)))
        } else {
            guard.max_observed_local_ns = guard.max_observed_local_ns.max(now_ns);
            let boot_ns = guard.unanchored_boot_ns(now_ns);
            (NTP_EPOCH_OFFSET_SECS << 32).saturating_add(compact_timestamp_from_ns(boot_ns))
        };
        if ts <= guard.last_ntp {
            ts = guard.last_ntp.saturating_add(1);
        }
        guard.last_ntp = ts;
        ts
    }

    /// Maps an arbitrary monotonic timestamp (`pts_ns` in the shared session `TimestampNs` epoch)
    /// onto the RFC 5905 `1900`-epoch Q32.32 NTP timeline (`(NTP_EPOCH_OFFSET_SECS << 32) + ...`)
    /// without advancing wall-clock `last_ntp`.
    pub fn ntp_compact_for_pts(&self, pts_ns: TimestampNs) -> u64 {
        let sender_master = self.is_sender_master();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.max_observed_local_ns = guard.max_observed_local_ns.max(pts_ns);
        if !sender_master && guard.anchored {
            (NTP_EPOCH_OFFSET_SECS << 32)
                .saturating_add(compact_from_fns(guard.disciplined_fns_at(pts_ns)))
        } else {
            let boot_ns = guard.unanchored_boot_ns(pts_ns);
            (NTP_EPOCH_OFFSET_SECS << 32).saturating_add(compact_timestamp_from_ns(boot_ns))
        }
    }

    /// Pure `sans-I/O` strictly monotonic 64-bit Q32.32 boot-relative / receiver-uptime compact
    /// video timestamp at `now_ns` for `streamType = 110` `ApScreenProtocolHeader.network_time`
    /// (**never** adding `NTP_EPOCH_OFFSET_SECS`, `bit 63 == 0`).
    pub fn now_video_ntp_compact_at(&self, now_ns: TimestampNs) -> u64 {
        let sender_master = self.is_sender_master();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let use_anchored = !sender_master && guard.anchored;
        if use_anchored != guard.last_video_was_anchored {
            guard.last_video_compact = 0;
            guard.last_video_was_anchored = use_anchored;
        }
        let mut ts = if use_anchored {
            guard.maybe_commit_expired_horizon(now_ns);
            compact_from_fns(guard.disciplined_fns_at(now_ns))
        } else {
            guard.max_observed_local_ns = guard.max_observed_local_ns.max(now_ns);
            compact_timestamp_from_ns(guard.unanchored_boot_ns(now_ns))
        };
        if ts <= guard.last_video_compact {
            ts = guard.last_video_compact.saturating_add(1);
        }
        guard.last_video_compact = ts;
        ts
    }

    /// Maps a monotonic capture presentation timestamp (`pts_ns` in the shared session
    /// `TimestampNs` epoch) onto the `streamType = 110` Q32.32 `network_time` timeline
    /// (**never** adding `NTP_EPOCH_OFFSET_SECS`, `bit 63 == 0`) without coupling to or
    /// advancing wall-clock `last_video_compact` or `last_ntp`.
    pub fn video_ntp_compact_for_pts(&self, pts_ns: TimestampNs) -> u64 {
        let sender_master = self.is_sender_master();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.max_observed_local_ns = guard.max_observed_local_ns.max(pts_ns);
        if !sender_master && guard.anchored {
            compact_from_fns(guard.disciplined_fns_at(pts_ns))
        } else {
            compact_timestamp_from_ns(guard.unanchored_boot_ns(pts_ns))
        }
    }

    /// Returns the current strictly monotonic presentation timestamp in nanoseconds.
    pub fn now_ptp_nanos(&self) -> u64 {
        self.now_ptp_nanos_at(self.wall_now_ns())
    }

    /// Returns the current strictly monotonic 64-bit RFC 5905 `1900`-epoch Q32.32 NTP timestamp.
    pub fn now_ntp_compact(&self) -> u64 {
        self.now_ntp_compact_at(self.wall_now_ns())
    }

    /// Returns the current strictly monotonic 64-bit Q32.32 `streamType = 110` video `network_time`.
    pub fn now_video_ntp_compact(&self) -> u64 {
        self.now_video_ntp_compact_at(self.wall_now_ns())
    }
}

/// Sub-sample modular `u32` α-β (2nd-order PI) phase/frequency tracker locking periodic `0x80`
/// `TimeAnnounce` packets to the live `48 kHz` or `44.1 kHz` audio oscillator without deadband
/// cliff jumps.
///
/// Filters short-term PipeWire quantum/batching jitter (`±1–50 ms`) down to single-sample slews
/// (`<= 16` samples/s at `48 kHz`, `<= 15` samples/s at `44.1 kHz`) while tracking `±300 ppm`
/// relative crystal skew with zero steady-state phase error across multi-day `u32` RTP wraparounds.
#[derive(Debug, Clone)]
struct RtpPhaseLockTracker {
    sample_rate: u32,
    initialized: bool,
    last_ptp_ns: u64,
    tracked_rtp: u32,
    tracked_rtp_sub: i64,
    freq_offset_fp: i64,
}

impl Default for RtpPhaseLockTracker {
    fn default() -> Self {
        Self::with_sample_rate(ALAC_SAMPLE_RATE)
    }
}

impl RtpPhaseLockTracker {
    fn with_sample_rate(sample_rate: u32) -> Self {
        Self {
            sample_rate: if sample_rate == 0 {
                ALAC_SAMPLE_RATE
            } else {
                sample_rate
            },
            initialized: false,
            last_ptp_ns: 0,
            tracked_rtp: 0,
            tracked_rtp_sub: 0,
            freq_offset_fp: 0,
        }
    }

    fn set_sample_rate(&mut self, sample_rate: u32) {
        let sr = if sample_rate == 0 {
            ALAC_SAMPLE_RATE
        } else {
            sample_rate
        };
        if self.sample_rate != sr {
            *self = Self::with_sample_rate(sr);
        }
    }

    fn reset_full(&mut self) {
        *self = Self::with_sample_rate(self.sample_rate);
    }

    fn reset_phase_preserving_rate(&mut self) {
        self.initialized = false;
        self.last_ptp_ns = 0;
        self.tracked_rtp = 0;
        self.tracked_rtp_sub = 0;
    }

    #[inline]
    fn rounded_rtp(&self) -> u32 {
        if self.tracked_rtp_sub >= (RTP_SUB_SCALE / 2) as i64 {
            self.tracked_rtp.wrapping_add(1)
        } else {
            self.tracked_rtp
        }
    }

    fn predict_rtp_at(&self, ptp_ns: u64) -> Option<u32> {
        if !self.initialized || self.last_ptp_ns == 0 {
            return None;
        }
        if ptp_ns <= self.last_ptp_ns {
            return Some(self.rounded_rtp());
        }
        let dt_ns = ptp_ns - self.last_ptp_ns;
        let sr = self.sample_rate.max(1) as i128;
        let rate_fp = sr * RTP_SUB_SCALE + (self.freq_offset_fp as i128);
        let adv_fp = ((dt_ns as i128) * rate_fp) / 1_000_000_000;
        let total_sub = (self.tracked_rtp_sub as i128) + adv_fp;
        let whole = total_sub.div_euclid(RTP_SUB_SCALE);
        let rem_sub = total_sub.rem_euclid(RTP_SUB_SCALE);
        let mut rtp = self
            .tracked_rtp
            .wrapping_add((whole.rem_euclid(1i128 << 32)) as u32);
        if rem_sub >= RTP_SUB_SCALE / 2 {
            rtp = rtp.wrapping_add(1);
        }
        Some(rtp)
    }

    fn step(&mut self, ptp_ns: u64, raw_rtp_ts: u32, is_first: bool) -> u32 {
        if is_first || !self.initialized || self.last_ptp_ns == 0 {
            self.initialized = true;
            self.last_ptp_ns = ptp_ns;
            self.tracked_rtp = raw_rtp_ts;
            self.tracked_rtp_sub = 0;
            return raw_rtp_ts;
        }
        if ptp_ns <= self.last_ptp_ns {
            return self.rounded_rtp();
        }

        let dt_ns = ptp_ns - self.last_ptp_ns;
        let sr = self.sample_rate.max(1) as i128;
        let nom_rate_fp: i128 = sr * RTP_SUB_SCALE;
        let pred_rate_fp: i128 = nom_rate_fp + (self.freq_offset_fp as i128);
        let pred_adv_fp: i128 = ((dt_ns as i128) * pred_rate_fp) / 1_000_000_000;
        let pred_total_sub: i128 = (self.tracked_rtp_sub as i128) + pred_adv_fp;
        let pred_whole: i128 = pred_total_sub.div_euclid(RTP_SUB_SCALE);
        let pred_sub: i128 = pred_total_sub.rem_euclid(RTP_SUB_SCALE);
        let pred_rtp: u32 = self
            .tracked_rtp
            .wrapping_add((pred_whole.rem_euclid(1i128 << 32)) as u32);

        let diff_whole: i128 = (raw_rtp_ts.wrapping_sub(pred_rtp) as i32) as i128;
        let err_fp: i128 = diff_whole * RTP_SUB_SCALE - pred_sub;

        let recenter_threshold_fp: i128 = (sr / 2) * RTP_SUB_SCALE;
        if err_fp.abs() > recenter_threshold_fp {
            self.last_ptp_ns = ptp_ns;
            self.tracked_rtp = raw_rtp_ts;
            self.tracked_rtp_sub = 0;
            return raw_rtp_ts;
        }

        // Scale rate-clamp & proportional-slew limits proportionally to `sample_rate`
        // (`±317.5 ppm` learned crystal skew; `<= 16` samples/s at 48 kHz, `<= 15` at 44.1 kHz).
        let max_freq_offset_fp: i128 =
            (sr * BASE_MAX_RTP_FREQ_OFFSET_FP_44K1) / (ALAC_SAMPLE_RATE as i128);
        let max_prop_slew_fp: i128 =
            (sr * BASE_MAX_RTP_PROP_SLEW_FP_44K1) / (ALAC_SAMPLE_RATE as i128);
        let max_total_slew_fp: i128 = if self.sample_rate >= 48_000 {
            MAX_RTP_TOTAL_SLEW_FP_48K
        } else {
            MAX_RTP_TOTAL_SLEW_FP_44K1
        };

        // Critically-damped 2nd-order PI phase/rate tracker (omega_n = 0.05 rad/s, zeta = 1.0):
        // - K_i = 0.0025 s^-2 -> i_step_fp = (err_fp * dt_ns) / 400_000_000_000
        // - K_p = 0.10 s^-1   -> p_slew_fp = err_fp / 10
        let dt_int_ns = dt_ns.min(2_000_000_000) as i128;
        let i_step_fp = (err_fp * dt_int_ns) / 400_000_000_000;
        self.freq_offset_fp = ((self.freq_offset_fp as i128) + i_step_fp)
            .clamp(-max_freq_offset_fp, max_freq_offset_fp) as i64;
        let p_slew_fp = (err_fp / 10).clamp(-max_prop_slew_fp, max_prop_slew_fp);
        let total_offset_fp = ((self.freq_offset_fp as i128) + p_slew_fp)
            .clamp(-max_total_slew_fp, max_total_slew_fp);

        let actual_adv_fp = ((dt_ns as i128) * (nom_rate_fp + total_offset_fp)) / 1_000_000_000;
        let new_total_sub = (self.tracked_rtp_sub as i128) + actual_adv_fp;
        let add_whole = new_total_sub.div_euclid(RTP_SUB_SCALE);
        self.tracked_rtp_sub = new_total_sub.rem_euclid(RTP_SUB_SCALE) as i64;
        self.tracked_rtp = self
            .tracked_rtp
            .wrapping_add((add_whole.rem_euclid(1i128 << 32)) as u32);
        self.last_ptp_ns = ptp_ns;
        self.rounded_rtp()
    }
}

/// Packs a 32-byte AirPlay 2 NTP timing request (`PT = 0xD2`, seq `0x0007`) carrying the
/// sender's RFC 5905 `1900`-epoch Q32.32 transmit timestamp `tx_ntp_compact`.
///
/// Sending this outbound datagram from our bound `TimingUdp` `"timingPort"` to the receiver's
/// advertised `"timingPort"` opens a stateful firewall (`nf_conntrack`) pinhole so subsequent
/// inbound `0xD2` probes from the receiver pass default-deny host firewalls automatically.
///
/// # Examples
///
/// ```rust
/// use throwbeam_core::{
///     pack_ntp_timing_request, pack_ntp_timing_response, NTP_TIMING_PACKET_LEN,
///     NTP_TIMING_REQ_PAYLOAD_TYPE, NTP_TIMING_RESP_PAYLOAD_TYPE,
/// };
///
/// let req = pack_ntp_timing_request(0xE800_0001_0000_0000);
/// assert_eq!(req.len(), NTP_TIMING_PACKET_LEN);
/// assert_eq!(req[1], NTP_TIMING_REQ_PAYLOAD_TYPE);
///
/// let resp = pack_ntp_timing_response(&req, 0xE800_0001_0000_1000, 0xE800_0001_0000_2000);
/// let resp = resp.unwrap_or([0u8; NTP_TIMING_PACKET_LEN]);
/// assert_eq!(resp[1], NTP_TIMING_RESP_PAYLOAD_TYPE);
/// assert_eq!(&resp[2..4], &req[2..4]);
/// assert_eq!(&resp[8..16], &req[24..32]);
/// ```
pub fn pack_ntp_timing_request(tx_ntp_compact: u64) -> [u8; NTP_TIMING_PACKET_LEN] {
    let mut pkt = [0u8; NTP_TIMING_PACKET_LEN];
    pkt[0] = 0x80;
    pkt[1] = NTP_TIMING_REQ_PAYLOAD_TYPE;
    pkt[2..4].copy_from_slice(&PTP_SYNC_FIRST_SEQ_WORD.to_be_bytes());
    pkt[24..32].copy_from_slice(&tx_ntp_compact.to_be_bytes());
    pkt
}

/// Packs a 32-byte AirPlay 2 NTP timing response (`PT = 0xD3`) answering an incoming 32-byte
/// `0xD2` (or `0x52`) NTP timing request on `TimingUdp` or `AudioControlUdp`, echoing the
/// receiver's 16-bit sequence number in `pkt[2..4]`.
pub fn pack_ntp_timing_response(
    req: &[u8],
    rx_ntp_compact: u64,
    tx_ntp_compact: u64,
) -> Option<[u8; NTP_TIMING_PACKET_LEN]> {
    if req.len() != NTP_TIMING_PACKET_LEN || (req[0] & 0xC0) != 0x80 {
        return None;
    }
    let pt = req[1];
    if pt != NTP_TIMING_REQ_PAYLOAD_TYPE && pt != (NTP_TIMING_REQ_PAYLOAD_TYPE & 0x7F) {
        return None;
    }
    let mut pkt = [0u8; NTP_TIMING_PACKET_LEN];
    pkt[0] = 0x80;
    pkt[1] = NTP_TIMING_RESP_PAYLOAD_TYPE;
    pkt[2..4].copy_from_slice(&req[2..4]);
    pkt[8..16].copy_from_slice(&req[24..32]);
    pkt[16..24].copy_from_slice(&rx_ntp_compact.to_be_bytes());
    pkt[24..32].copy_from_slice(&tx_ntp_compact.to_be_bytes());
    Some(pkt)
}

/// Decoded 28-byte AirPlay 2 PTP `TimeAnnounce` (`PT = 0xD7`) datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtpSyncPacket {
    pub is_first: bool,
    pub payload_type: u8,
    pub sequence: u16,
    pub playhead_rtp: u32,
    pub ptp_nanos: u64,
    pub next_rtp: u32,
    pub timeline_id: u64,
}

/// Decoded 20-byte AirPlay 2 NTP `TimeAnnounce` (`PT = 0xD4`) datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtpSyncPacket {
    pub is_first: bool,
    pub payload_type: u8,
    pub sequence: u16,
    pub playhead_rtp: u32,
    pub ntp_compact: u64,
    pub next_rtp: u32,
}

/// Packs a 28-byte unprivileged AirPlay 2 PTP `TimeAnnounce` (`PT = 0xD7`) packet.
///
/// # Examples
///
/// ```rust
/// # fn main() -> Result<(), throwbeam_core::CoreError> {
/// use throwbeam_core::{
///     pack_ptp_time_announce, unpack_ptp_time_announce, PTP_PAYLOAD_TYPE, PTP_SYNC_PACKET_LEN,
/// };
///
/// let pkt = pack_ptp_time_announce(
///     0x0001_0000,
///     1_700_000_000_000_000_000,
///     0x0001_0160,
///     0x0011_22FF_FE33_4455,
///     true,
/// );
/// assert_eq!(pkt.len(), PTP_SYNC_PACKET_LEN);
///
/// let parsed = unpack_ptp_time_announce(&pkt)?;
/// assert!(parsed.is_first);
/// assert_eq!(parsed.payload_type, PTP_PAYLOAD_TYPE);
/// assert_eq!(parsed.playhead_rtp, 0x0001_0000);
/// assert_eq!(parsed.ptp_nanos, 1_700_000_000_000_000_000);
/// assert_eq!(parsed.next_rtp, 0x0001_0160);
/// assert_eq!(parsed.timeline_id, 0x0011_22FF_FE33_4455);
/// # Ok(())
/// # }
/// ```
pub fn pack_ptp_time_announce(
    playhead_rtp: u32,
    ptp_nanos: u64,
    next_rtp: u32,
    timeline_id: u64,
    is_first: bool,
) -> [u8; PTP_SYNC_PACKET_LEN] {
    let mut pkt = [0u8; PTP_SYNC_PACKET_LEN];
    let seq_word = if is_first {
        PTP_SYNC_FIRST_SEQ_WORD
    } else {
        PTP_SYNC_SEQ_WORD
    };
    pkt[0] = if is_first { 0x90 } else { 0x80 };
    pkt[1] = PTP_PAYLOAD_TYPE;
    pkt[2..4].copy_from_slice(&seq_word.to_be_bytes());
    pkt[4..8].copy_from_slice(&playhead_rtp.to_be_bytes());
    pkt[8..16].copy_from_slice(&ptp_nanos.to_be_bytes());
    pkt[16..20].copy_from_slice(&next_rtp.to_be_bytes());
    pkt[20..28].copy_from_slice(&timeline_id.to_be_bytes());
    pkt
}

/// Unpacks a 28-byte AirPlay 2 PTP `TimeAnnounce` (`PT = 0xD7`) packet.
pub fn unpack_ptp_time_announce(data: &[u8]) -> Result<PtpSyncPacket, CoreError> {
    if data.len() < PTP_SYNC_PACKET_LEN {
        return Err(CoreError::ProtocolParse(format!(
            "PTP TimeAnnounce packet too short: {} bytes (expected {})",
            data.len(),
            PTP_SYNC_PACKET_LEN
        )));
    }
    let pt = data[1];
    if pt != PTP_PAYLOAD_TYPE {
        return Err(CoreError::ProtocolParse(format!(
            "unexpected PTP TimeAnnounce payload type 0x{pt:02x} (expected 0x{PTP_PAYLOAD_TYPE:02x})"
        )));
    }
    Ok(PtpSyncPacket {
        is_first: data[0] == 0x90,
        payload_type: pt,
        sequence: u16::from_be_bytes([data[2], data[3]]),
        playhead_rtp: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        ptp_nanos: u64::from_be_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]),
        next_rtp: u32::from_be_bytes([data[16], data[17], data[18], data[19]]),
        timeline_id: u64::from_be_bytes([
            data[20], data[21], data[22], data[23], data[24], data[25], data[26], data[27],
        ]),
    })
}

/// Packs a 20-byte AirPlay 2 NTP `TimeAnnounce` (`PT = 0xD4`) packet.
pub fn pack_ntp_time_announce(
    playhead_rtp: u32,
    ntp_compact: u64,
    next_rtp: u32,
    is_first: bool,
) -> [u8; NTP_SYNC_PACKET_LEN] {
    let mut pkt = [0u8; NTP_SYNC_PACKET_LEN];
    let seq_word = if is_first {
        PTP_SYNC_FIRST_SEQ_WORD
    } else {
        PTP_SYNC_SEQ_WORD
    };
    pkt[0] = if is_first { 0x90 } else { 0x80 };
    pkt[1] = NTP_PAYLOAD_TYPE;
    pkt[2..4].copy_from_slice(&seq_word.to_be_bytes());
    pkt[4..8].copy_from_slice(&playhead_rtp.to_be_bytes());
    pkt[8..16].copy_from_slice(&ntp_compact.to_be_bytes());
    pkt[16..20].copy_from_slice(&next_rtp.to_be_bytes());
    pkt
}

/// Unpacks a 20-byte AirPlay 2 NTP `TimeAnnounce` (`PT = 0xD4`) packet.
pub fn unpack_ntp_time_announce(data: &[u8]) -> Result<NtpSyncPacket, CoreError> {
    if data.len() < NTP_SYNC_PACKET_LEN {
        return Err(CoreError::ProtocolParse(format!(
            "NTP TimeAnnounce packet too short: {} bytes (expected {})",
            data.len(),
            NTP_SYNC_PACKET_LEN
        )));
    }
    let pt = data[1];
    if pt != NTP_PAYLOAD_TYPE {
        return Err(CoreError::ProtocolParse(format!(
            "unexpected NTP TimeAnnounce payload type 0x{pt:02x} (expected 0x{NTP_PAYLOAD_TYPE:02x})"
        )));
    }
    Ok(NtpSyncPacket {
        is_first: data[0] == 0x90,
        payload_type: pt,
        sequence: u16::from_be_bytes([data[2], data[3]]),
        playhead_rtp: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        ntp_compact: u64::from_be_bytes([
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ]),
        next_rtp: u32::from_be_bytes([data[16], data[17], data[18], data[19]]),
    })
}

/// Pure `sans-I/O` PTP (`0xD7`) + NTP (`0xD4`) clock synchronization state machine.
///
/// Handles:
/// 1. Direct NTP (`0xD4`, `20` bytes) when `supports_ptp == false`.
/// 2. Explicit `TimingMode::NtpFallback` (`0xD4`, `20` bytes) via [`Self::force_ntp_fallback`]
///    when Phase 1 Control `SETUP` rejects `"timingProtocol": "PTP"` with non-`200` and succeeds
///    on `"timingProtocol": "NTP"` retry.
/// 3. Continuous `1.0 s` PTP (`0xD7`, `28` bytes) whenever Phase 1 Control `SETUP` succeeded with
///    `"timingProtocol": "PTP"` — both in unprivileged port-override mode with `ClockID == 0`
///    (`TimingMode::Ptp`, e.g., `tvOS 27.2+` empty `timingPeerList` and `0` `EventTcp` bytes) and
///    confirmed peer-clock mode with `ClockID != 0` (`TimingMode::PtpConfirmed` from Phase 1
///    `SETUP` or `EventTcp` `updateTimingPeerInfo`).
pub struct ClockSyncMachine {
    clock: Arc<TimingClock>,
    mode: TimingMode,
    sample_rate: u32,
    lead_samples: u32,
    sync_interval_ns: TimestampNs,
    next_sync_ns: Option<TimestampNs>,
    tracker: RtpPhaseLockTracker,
    packets_sent: u64,
    tx_queue: VecDeque<Vec<u8>>,
}

impl ClockSyncMachine {
    pub fn new(clock: Arc<TimingClock>, supports_ptp: bool, initial_clock_id: u64) -> Self {
        Self::with_sample_rate(clock, supports_ptp, initial_clock_id, ALAC_SAMPLE_RATE)
    }

    pub fn with_sample_rate(
        clock: Arc<TimingClock>,
        supports_ptp: bool,
        initial_clock_id: u64,
        sample_rate: u32,
    ) -> Self {
        let sr = if sample_rate == 0 {
            ALAC_SAMPLE_RATE
        } else {
            sample_rate
        };
        Self::with_sample_rate_and_lead(clock, supports_ptp, initial_clock_id, sr, sr / 10)
    }

    /// Creates a [`ClockSyncMachine`] with an explicit audio `sample_rate` and `lead_samples`
    /// playout cushion (falling back to `sr / 10` if `lead_samples == 0`).
    pub fn with_sample_rate_and_lead(
        clock: Arc<TimingClock>,
        supports_ptp: bool,
        initial_clock_id: u64,
        sample_rate: u32,
        lead_samples: u32,
    ) -> Self {
        let sr = if sample_rate == 0 {
            ALAC_SAMPLE_RATE
        } else {
            sample_rate
        };
        let eff_lead = if lead_samples == 0 {
            sr / 10
        } else {
            lead_samples
        };
        if supports_ptp && initial_clock_id != 0 {
            clock.set_timeline_id(initial_clock_id);
        }
        let mode = if !supports_ptp {
            TimingMode::Ntp
        } else if initial_clock_id != 0 {
            TimingMode::PtpConfirmed
        } else {
            TimingMode::Ptp
        };
        Self {
            clock,
            mode,
            sample_rate: sr,
            lead_samples: eff_lead,
            sync_interval_ns: SYNC_INTERVAL_NS,
            next_sync_ns: None,
            tracker: RtpPhaseLockTracker::with_sample_rate(sr),
            packets_sent: 0,
            tx_queue: VecDeque::new(),
        }
    }

    /// Updates the active audio sample rate (`48,000 Hz` -> `4,800`-sample `100.0 ms` lead;
    /// `44,100 Hz` -> `4,410`-sample `100.0 ms` lead).
    pub fn set_sample_rate(&mut self, sample_rate: u32) {
        let sr = if sample_rate == 0 {
            ALAC_SAMPLE_RATE
        } else {
            sample_rate
        };
        self.sample_rate = sr;
        self.lead_samples = sr / 10;
        self.tracker.set_sample_rate(sr);
    }

    /// Overrides the playout cushion in audio samples (`lead_samples == 0` restores `sr / 10`).
    pub fn set_playout_lead_samples(&mut self, lead_samples: u32) {
        self.lead_samples = if lead_samples == 0 {
            self.sample_rate / 10
        } else {
            lead_samples
        };
    }

    #[inline]
    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    #[inline]
    pub const fn playout_lead_samples(&self) -> u32 {
        self.lead_samples
    }

    pub fn mode(&self) -> TimingMode {
        self.mode
    }

    pub fn clock(&self) -> &Arc<TimingClock> {
        &self.clock
    }

    pub fn packets_sent(&self) -> u64 {
        self.packets_sent
    }

    /// Starts periodic `TimeAnnounce` generation at `now_ns` using `current_rtp_ts`,
    /// queuing the initial (`0x90`) packet immediately.
    pub fn start(&mut self, now_ns: TimestampNs, current_rtp_ts: u32) {
        if self.mode == TimingMode::Ptp && self.clock.timeline_id() != 0 {
            self.mode = TimingMode::PtpConfirmed;
        }
        self.emit_sync_packet(now_ns, current_rtp_ts, true);
        self.next_sync_ns = Some(now_ns.saturating_add(self.sync_interval_ns));
    }

    /// Forces immediate transition to `TimingMode::NtpFallback` (used strictly when Phase 1
    /// Control `SETUP` rejected `"timingProtocol": "PTP"` and succeeded on `"NTP"` retry).
    pub fn force_ntp_fallback(&mut self, now_ns: TimestampNs, current_rtp_ts: u32) {
        self.mode = TimingMode::NtpFallback;
        self.tracker.reset_full();
        if self.next_sync_ns.is_some() {
            self.emit_sync_packet(now_ns, current_rtp_ts, true);
            self.next_sync_ns = Some(now_ns.saturating_add(self.sync_interval_ns));
        }
    }

    /// Resets the PTP-to-RTP phase anchor and immediately queues a fresh initial (`0x90`)
    /// `TimeAnnounce` packet aligned to `current_rtp_ts` at `now_ns` (used ONLY when live audio
    /// begins flowing after video setup/cipher probing or after an audio idle/hot-swap gap > 150 ms
    /// so the receiver's playout cushion centers on the full 100 ms lead while preserving any
    /// already-learned crystal skew).
    pub fn reset_anchor(&mut self, now_ns: TimestampNs, current_rtp_ts: u32) {
        self.tracker.reset_phase_preserving_rate();
        self.emit_sync_packet(now_ns, current_rtp_ts, true);
        self.next_sync_ns = Some(now_ns.saturating_add(self.sync_interval_ns));
    }

    /// Computes the current monotonic `44.1 kHz` expected RTP timestamp at `now_ns` based on the
    /// active phase/rate-locked PTP-to-RTP tracker (returns `None` before the first anchor).
    pub fn expected_rtp_at(&self, now_ns: TimestampNs) -> Option<u32> {
        let ptp_ns = self.clock.now_ptp_nanos_at(now_ns);
        self.tracker.predict_rtp_at(ptp_ns)
    }

    /// Notifies the state machine that a non-zero receiver `ClockID` arrived (via Phase 1 `SETUP`,
    /// `EventTcp` `updateTimingPeerInfo`, or `AudioControlUdp` timing reply).
    ///
    /// Returns `true` if this confirmed PTP mode (`TimingMode::Ptp -> TimingMode::PtpConfirmed`).
    pub fn on_clock_id_updated(&mut self, clock_id: u64) -> bool {
        if clock_id == 0
            || self.clock.is_sender_master()
            || matches!(self.mode, TimingMode::Ntp | TimingMode::NtpFallback)
        {
            return false;
        }
        self.clock.set_timeline_id(clock_id);
        if self.mode == TimingMode::Ptp {
            self.mode = TimingMode::PtpConfirmed;
            return true;
        }
        false
    }

    /// Next deadline (`TimestampNs`) when [`ClockSyncMachine::handle_timeout`] must be invoked.
    pub fn poll_timeout(&self) -> Option<TimestampNs> {
        self.next_sync_ns
    }

    /// Advances the periodic `1.0 s` `TimeAnnounce` timer at `now_ns`, emitting `28`-byte `0x80 0xD7`
    /// packets on negotiated `"PTP"` sessions (`TimingMode::Ptp` and `TimingMode::PtpConfirmed`) or
    /// `20`-byte `0x80 0xD4` packets on negotiated `"NTP"` sessions (`TimingMode::Ntp` and
    /// `TimingMode::NtpFallback`).
    pub fn handle_timeout(&mut self, now_ns: TimestampNs, current_rtp_ts: u32) -> bool {
        if let Some(next_sync) = self.next_sync_ns {
            if now_ns >= next_sync {
                if self.mode == TimingMode::Ptp && self.clock.timeline_id() != 0 {
                    self.mode = TimingMode::PtpConfirmed;
                }
                self.emit_sync_packet(now_ns, current_rtp_ts, false);
                let next_grid = if now_ns.saturating_sub(next_sync) < self.sync_interval_ns {
                    next_sync.saturating_add(self.sync_interval_ns)
                } else {
                    now_ns.saturating_add(self.sync_interval_ns)
                };
                self.next_sync_ns = Some(next_grid);
            }
        }

        false
    }

    /// Drains the next outbound `TimeAnnounce` UDP datagram (`28B` PTP `0xD7` or `20B` NTP `0xD4`).
    pub fn poll_datagram(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }

    fn emit_sync_packet(&mut self, now_ns: TimestampNs, raw_rtp_ts: u32, is_first: bool) {
        let ptp_ns = self.clock.now_ptp_nanos_at(now_ns);
        let effective_rtp = self.tracker.step(ptp_ns, raw_rtp_ts, is_first);
        let playhead = effective_rtp.wrapping_sub(self.lead_samples);

        match self.mode {
            TimingMode::Ptp | TimingMode::PtpConfirmed => {
                let pkt = pack_ptp_time_announce(
                    playhead,
                    ptp_ns,
                    effective_rtp,
                    self.clock.timeline_id(),
                    is_first,
                );
                self.tx_queue.push_back(pkt.to_vec());
            }
            TimingMode::Ntp | TimingMode::NtpFallback => {
                let ntp_compact = self.clock.now_ntp_compact_at(now_ns);
                let pkt = pack_ntp_time_announce(playhead, ntp_compact, effective_rtp, is_first);
                self.tx_queue.push_back(pkt.to_vec());
            }
        }
        self.packets_sent = self.packets_sent.wrapping_add(1);
    }
}

/// Applies WMM Voice QoS (`IP_TOS` / `IPV6_TCLASS = 0xB8`, DSCP EF = 46 -> Wi-Fi WMM `AC_VO` queue)
/// to a UDP socket.
pub fn configure_voice_qos_udp(socket: &UdpSocket) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        let tos: libc::c_int = 0xB8;
        let buf_sz: libc::c_int = 128 * 1024;
        let is_v6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
        // SAFETY: `fd` is borrowed from live `socket` (`&UdpSocket`), and `&tos` / `&buf_sz`
        // point to stack-allocated `libc::c_int` values with exact `size_of::<libc::c_int>()`.
        unsafe {
            if is_v6 {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    (&tos as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_TOS,
                    (&tos as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&buf_sz as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&buf_sz as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
    }
}

#[inline]
fn loopback_wakeup_addr(bound: SocketAddr) -> SocketAddr {
    let ip = match bound.ip() {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        }
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => {
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        }
        other => other,
    };
    SocketAddr::new(ip, bound.port())
}

#[inline]
fn poke_udp_wakeup(wake_addr: Option<SocketAddr>) {
    let Some(target) = wake_addr else {
        return;
    };
    let bind_addr = if target.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    };
    if let Ok(poke) = UdpSocket::bind(bind_addr) {
        let _ = poke.send_to(&[0u8; 1], target);
    }
}

/// Dedicated unprivileged UDP `"timingPort"` responder answering incoming `32`-byte `0xD2`
/// (or `0x52`) NTP timing probes with `32`-byte `0xD3` (`pack_ntp_timing_response`) back to the
/// peer's `src` `SocketAddr` — including during Phase 1 Control `SETUP` before Phase 2 exists.
pub struct NtpTimingResponder {
    local_port: u16,
    socket: Option<UdpSocket>,
    clock: Arc<TimingClock>,
    expected_peer_ip: Arc<Mutex<Option<IpAddr>>>,
    wake_addr: Option<SocketAddr>,
    stop_flag: Arc<AtomicBool>,
    responses_sent: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl NtpTimingResponder {
    pub fn bind_and_start(bind_ipv6: bool, clock: Arc<TimingClock>) -> Result<Self, CoreError> {
        let bind_addr = if bind_ipv6 { "[::]:0" } else { "0.0.0.0:0" };
        let socket = UdpSocket::bind(bind_addr)?;
        Self::start_with_socket_for_peer(socket, None, clock)
    }

    /// Binds an unprivileged UDP `"timingPort"` socket restricted to answering `0xD2`/`0x52`
    /// probes from `peer_ip` only.
    pub fn bind_and_start_for_peer(
        peer_ip: IpAddr,
        clock: Arc<TimingClock>,
    ) -> Result<Self, CoreError> {
        let bind_addr = if peer_ip.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr)?;
        Self::start_with_socket_for_peer(socket, Some(peer_ip), clock)
    }

    pub fn start_with_socket(
        socket: UdpSocket,
        clock: Arc<TimingClock>,
    ) -> Result<Self, CoreError> {
        Self::start_with_socket_for_peer(socket, None, clock)
    }

    pub fn start_with_socket_for_peer(
        socket: UdpSocket,
        expected_peer_ip: Option<IpAddr>,
        clock: Arc<TimingClock>,
    ) -> Result<Self, CoreError> {
        configure_voice_qos_udp(&socket);
        let bound_addr = socket.local_addr()?;
        let local_port = bound_addr.port();
        let wake_addr = Some(loopback_wakeup_addr(bound_addr));
        socket.set_write_timeout(Some(Duration::from_millis(200)))?;
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        let tx_socket = socket.try_clone()?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let responses_sent = Arc::new(AtomicU64::new(0));
        let expected_peer = Arc::new(Mutex::new(expected_peer_ip));
        let stop_bg = Arc::clone(&stop_flag);
        let sent_bg = Arc::clone(&responses_sent);
        let peer_bg = Arc::clone(&expected_peer);
        let clock_bg = Arc::clone(&clock);

        let handle = thread::Builder::new()
            .name("throwbeam-ntp-timing".to_string())
            .spawn(move || {
                let mut buf = [0u8; 512];
                let mut resp_window_start = Instant::now();
                let mut resp_in_window: u32 = 0;
                while !stop_bg.load(Ordering::Acquire) {
                    match socket.recv_from(&mut buf) {
                        Ok((n, src))
                            if n == NTP_TIMING_PACKET_LEN
                                && (buf[0] & 0xC0) == 0x80
                                && matches!(buf[1], 0xD2 | 0x52) =>
                        {
                            let peer_ok = (*peer_bg.lock().unwrap_or_else(|e| e.into_inner()))
                                .is_none_or(|target_ip| ips_match(src.ip(), target_ip));
                            if !peer_ok {
                                continue;
                            }
                            let now_inst = Instant::now();
                            if now_inst.saturating_duration_since(resp_window_start)
                                >= Duration::from_secs(1)
                            {
                                resp_window_start = now_inst;
                                resp_in_window = 0;
                            }
                            if resp_in_window >= MAX_NTP_RESPONSES_PER_SEC {
                                continue;
                            }
                            let rx_ntp = clock_bg.now_ntp_compact();
                            let tx_ntp = clock_bg.now_ntp_compact().max(rx_ntp.saturating_add(1));
                            if let Some(reply) = pack_ntp_timing_response(&buf[..n], rx_ntp, tx_ntp)
                            {
                                sent_bg.fetch_add(1, Ordering::AcqRel);
                                if socket.send_to(&reply, src).is_ok() {
                                    resp_in_window = resp_in_window.saturating_add(1);
                                } else {
                                    sent_bg.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut => {}
                        Err(_) => {
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                }
            })
            .map_err(|e| CoreError::Network(format!("failed to spawn NTP timing thread: {e}")))?;

        Ok(Self {
            local_port,
            socket: Some(tx_socket),
            clock,
            expected_peer_ip: expected_peer,
            wake_addr,
            stop_flag,
            responses_sent,
            thread: Some(handle),
        })
    }

    /// Updates the authorized receiver IP for inbound `0xD2`/`0x52` probes.
    pub fn set_expected_peer_ip(&self, ip: Option<IpAddr>) {
        *self
            .expected_peer_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ip;
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Sends a 32-byte outbound AirPlay 2 `0xD2` NTP timing request from the bound `"timingPort"`
    /// socket to `remote_addr`, creating a stateful firewall (`nf_conntrack`) pinhole for inbound
    /// `0xD2` timing probes from the receiver.
    pub fn send_hole_punch(&self, remote_addr: SocketAddr) -> Result<(), CoreError> {
        {
            let mut guard = self
                .expected_peer_ip
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(expected) = *guard {
                if !ips_match(expected, remote_addr.ip()) {
                    return Err(CoreError::InvalidArgument(format!(
                        "hole-punch destination {} does not match authorized peer {expected}",
                        remote_addr.ip()
                    )));
                }
            } else {
                *guard = Some(remote_addr.ip());
            }
        }
        let Some(socket) = self.socket.as_ref() else {
            return Err(CoreError::Network(
                "NTP timing responder socket is closed".to_string(),
            ));
        };
        let pkt = pack_ntp_timing_request(self.clock.now_ntp_compact());
        socket.send_to(&pkt, remote_addr)?;
        Ok(())
    }

    pub fn responses_sent(&self) -> u64 {
        self.responses_sent.load(Ordering::Acquire)
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            poke_udp_wakeup(self.wake_addr);
            let _ = handle.join();
        }
        self.socket = None;
    }
}

impl Drop for NtpTimingResponder {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Unprivileged UDP `TimeAnnounce` (`PT = 0xD4` NTP or `PT = 0xD7` PTP) background synchronizer &
/// NACK responder for synchronous [`crate::airplay2::AirPlay2Sink`] sessions.
pub struct PtpTimeAnnouncer {
    wake_addr: Option<SocketAddr>,
    stop_flag: Arc<AtomicBool>,
    reanchor_flag: Arc<AtomicBool>,
    packets_sent: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl PtpTimeAnnouncer {
    pub fn start(
        local_socket: UdpSocket,
        remote_ctrl_addr: SocketAddr,
        clock: Arc<TimingClock>,
        interval: Duration,
    ) -> Result<Self, CoreError> {
        Self::start_with_audio(local_socket, remote_ctrl_addr, clock, interval, None, None)
    }

    /// Starts the PTP `TimeAnnounce` (`0xD7`) synchronizer phase-locked to a live audio RTP
    /// timestamp source (`live_rtp_ts`) and answering incoming `0xD5`/`0xCD` NACK datagrams
    /// (plus `0xD2` NTP timing requests) on `audioControlPort` via `audio_framer`.
    pub fn start_with_audio(
        local_socket: UdpSocket,
        remote_ctrl_addr: SocketAddr,
        clock: Arc<TimingClock>,
        interval: Duration,
        live_rtp_ts: Option<Arc<AtomicU32>>,
        audio_framer: Option<Arc<Mutex<AudioFramer>>>,
    ) -> Result<Self, CoreError> {
        Self::start_with_audio_and_rate(
            local_socket,
            remote_ctrl_addr,
            clock,
            interval,
            live_rtp_ts,
            audio_framer,
            ALAC_SAMPLE_RATE,
        )
    }

    /// Starts the PTP `TimeAnnounce` (`0xD7`) synchronizer parameterized by `sample_rate`
    /// (`48,000 Hz` or `44,100 Hz`), phase-locked to `live_rtp_ts` and answering incoming
    /// `0xD5`/`0xCD` NACK datagrams (plus `0xD2` NTP timing requests) via `audio_framer`.
    pub fn start_with_audio_and_rate(
        local_socket: UdpSocket,
        remote_ctrl_addr: SocketAddr,
        clock: Arc<TimingClock>,
        interval: Duration,
        live_rtp_ts: Option<Arc<AtomicU32>>,
        audio_framer: Option<Arc<Mutex<AudioFramer>>>,
        sample_rate: u32,
    ) -> Result<Self, CoreError> {
        Self::start_with_mode_and_rate(
            local_socket,
            remote_ctrl_addr,
            clock,
            interval,
            live_rtp_ts,
            audio_framer,
            true,
            sample_rate,
        )
    }

    /// Starts the `TimeAnnounce` synchronizer (`use_ptp = false` -> `20`-byte `0xD4` NTP;
    /// `use_ptp = true` -> `28`-byte `0xD7` PTP) parameterized by `sample_rate` (`48,000 Hz`
    /// or `44,100 Hz`), phase-locked to `live_rtp_ts` and answering incoming `0xD5`/`0xCD`
    /// NACK datagrams (plus `0xD2` NTP timing requests) back to the peer's `src` `SocketAddr`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_mode_and_rate(
        local_socket: UdpSocket,
        remote_ctrl_addr: SocketAddr,
        clock: Arc<TimingClock>,
        interval: Duration,
        live_rtp_ts: Option<Arc<AtomicU32>>,
        audio_framer: Option<Arc<Mutex<AudioFramer>>>,
        use_ptp: bool,
        sample_rate: u32,
    ) -> Result<Self, CoreError> {
        let sr = if sample_rate == 0 {
            ALAC_SAMPLE_RATE
        } else {
            sample_rate
        };
        Self::start_with_mode_rate_and_lead(
            local_socket,
            remote_ctrl_addr,
            clock,
            interval,
            live_rtp_ts,
            audio_framer,
            use_ptp,
            sr,
            sr / 10,
        )
    }

    /// Starts the `TimeAnnounce` synchronizer (`0xD4` NTP or `0xD7` PTP) with an explicit
    /// `sample_rate` and `lead_samples` playout cushion.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_mode_rate_and_lead(
        local_socket: UdpSocket,
        remote_ctrl_addr: SocketAddr,
        clock: Arc<TimingClock>,
        interval: Duration,
        live_rtp_ts: Option<Arc<AtomicU32>>,
        audio_framer: Option<Arc<Mutex<AudioFramer>>>,
        use_ptp: bool,
        sample_rate: u32,
        lead_samples: u32,
    ) -> Result<Self, CoreError> {
        let sr = if sample_rate == 0 {
            ALAC_SAMPLE_RATE
        } else {
            sample_rate
        };
        let lead_samples = if lead_samples == 0 {
            sr / 10
        } else {
            lead_samples
        };
        configure_voice_qos_udp(&local_socket);
        let wake_addr = local_socket.local_addr().ok().map(loopback_wakeup_addr);
        local_socket.set_write_timeout(Some(Duration::from_millis(300)))?;
        local_socket.set_read_timeout(Some(Duration::from_millis(50)))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let reanchor_flag = Arc::new(AtomicBool::new(false));
        let packets_sent = Arc::new(AtomicU64::new(0));

        let mut tracker = RtpPhaseLockTracker::with_sample_rate(sr);
        let init_ptp = clock.now_ptp_nanos();
        let init_rtp: u32 = live_rtp_ts
            .as_ref()
            .map_or(sr, |ts| ts.load(Ordering::Acquire));
        let effective_init = tracker.step(init_ptp, init_rtp, true);
        let initial_playhead = effective_init.wrapping_sub(lead_samples);
        packets_sent.fetch_add(1, Ordering::AcqRel);
        let init_sent = if use_ptp {
            let pkt = pack_ptp_time_announce(
                initial_playhead,
                init_ptp,
                effective_init,
                clock.timeline_id(),
                true,
            );
            local_socket.send_to(&pkt, remote_ctrl_addr).is_ok()
        } else {
            let pkt = pack_ntp_time_announce(
                initial_playhead,
                clock.now_ntp_compact(),
                effective_init,
                true,
            );
            local_socket.send_to(&pkt, remote_ctrl_addr).is_ok()
        };
        if !init_sent {
            packets_sent.fetch_sub(1, Ordering::AcqRel);
        }

        let stop_bg = Arc::clone(&stop_flag);
        let reanchor_bg = Arc::clone(&reanchor_flag);
        let sent_bg = Arc::clone(&packets_sent);
        let step_interval = interval.max(Duration::from_millis(50));

        let handle = thread::Builder::new()
            .name("throwbeam-ptp-sync".to_string())
            .spawn(move || {
                let mut nack_buf = [0u8; 512];
                let mut next_tick = Instant::now() + step_interval;
                let mut ntp_resp_window_start = Instant::now();
                let mut ntp_resp_in_window: u32 = 0;
                while !stop_bg.load(Ordering::Acquire) {
                    if reanchor_bg.swap(false, Ordering::AcqRel) {
                        let ptp_ns = clock.now_ptp_nanos();
                        let cur_rtp = live_rtp_ts
                            .as_ref()
                            .map_or(sr, |ts| ts.load(Ordering::Acquire));
                        tracker.reset_phase_preserving_rate();
                        let eff = tracker.step(ptp_ns, cur_rtp, true);
                        let playhead = eff.wrapping_sub(lead_samples);
                        sent_bg.fetch_add(1, Ordering::AcqRel);
                        let sent = if use_ptp {
                            let pkt = pack_ptp_time_announce(
                                playhead,
                                ptp_ns,
                                eff,
                                clock.timeline_id(),
                                true,
                            );
                            local_socket.send_to(&pkt, remote_ctrl_addr).is_ok()
                        } else {
                            let pkt = pack_ntp_time_announce(
                                playhead,
                                clock.now_ntp_compact(),
                                eff,
                                true,
                            );
                            local_socket.send_to(&pkt, remote_ctrl_addr).is_ok()
                        };
                        if !sent {
                            sent_bg.fetch_sub(1, Ordering::AcqRel);
                        }
                        next_tick = Instant::now() + step_interval;
                    }

                    let now = Instant::now();
                    if now >= next_tick {
                        let ptp_ns = clock.now_ptp_nanos();
                        let effective_rtp = if let Some(ref live) = live_rtp_ts {
                            let raw_rtp = live.load(Ordering::Acquire);
                            tracker.step(ptp_ns, raw_rtp, false)
                        } else {
                            let predicted = tracker.predict_rtp_at(ptp_ns).unwrap_or(sr);
                            tracker.step(ptp_ns, predicted, false)
                        };
                        let playhead = effective_rtp.wrapping_sub(lead_samples);
                        sent_bg.fetch_add(1, Ordering::AcqRel);
                        let sent = if use_ptp {
                            let pkt = pack_ptp_time_announce(
                                playhead,
                                ptp_ns,
                                effective_rtp,
                                clock.timeline_id(),
                                false,
                            );
                            local_socket.send_to(&pkt, remote_ctrl_addr).is_ok()
                        } else {
                            let pkt = pack_ntp_time_announce(
                                playhead,
                                clock.now_ntp_compact(),
                                effective_rtp,
                                false,
                            );
                            local_socket.send_to(&pkt, remote_ctrl_addr).is_ok()
                        };
                        if !sent {
                            sent_bg.fetch_sub(1, Ordering::AcqRel);
                        }
                        next_tick = if now.saturating_duration_since(next_tick) < step_interval {
                            next_tick + step_interval
                        } else {
                            now + step_interval
                        };
                        continue;
                    }

                    // Listen for incoming receiver NACK requests (0xD5 / 0xCD) or NTP timing (0xD2)
                    match local_socket.recv_from(&mut nack_buf) {
                        Ok((n, src)) if n >= 8 => {
                            if !ips_match(src.ip(), remote_ctrl_addr.ip()) {
                                continue;
                            }
                            if n == NTP_TIMING_PACKET_LEN
                                && (nack_buf[0] & 0xC0) == 0x80
                                && matches!(nack_buf[1], 0xD2 | 0x52)
                            {
                                let now_inst = Instant::now();
                                if now_inst.saturating_duration_since(ntp_resp_window_start)
                                    >= Duration::from_secs(1)
                                {
                                    ntp_resp_window_start = now_inst;
                                    ntp_resp_in_window = 0;
                                }
                                if ntp_resp_in_window >= MAX_NTP_RESPONSES_PER_SEC {
                                    continue;
                                }
                                let rx_ntp = clock.now_ntp_compact();
                                let tx_ntp = clock.now_ntp_compact().max(rx_ntp.saturating_add(1));
                                if let Some(reply) =
                                    pack_ntp_timing_response(&nack_buf[..n], rx_ntp, tx_ntp)
                                {
                                    if local_socket.send_to(&reply, src).is_ok() {
                                        ntp_resp_in_window = ntp_resp_in_window.saturating_add(1);
                                    }
                                }
                            } else if let Some(ref framer_arc) = audio_framer {
                                let resends = {
                                    let mut guard =
                                        framer_arc.lock().unwrap_or_else(|e| e.into_inner());
                                    guard.handle_nack_datagram(&nack_buf[..n])
                                };
                                for resend in resends {
                                    let _ = local_socket.send_to(&resend, remote_ctrl_addr);
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut => {}
                        Err(_) => {
                            let rem = next_tick.saturating_duration_since(Instant::now());
                            thread::sleep(rem.min(Duration::from_millis(50)));
                        }
                    }
                }
            })
            .map_err(|e| CoreError::Network(format!("failed to spawn PTP sync thread: {e}")))?;

        Ok(Self {
            wake_addr,
            stop_flag,
            reanchor_flag,
            packets_sent,
            thread: Some(handle),
        })
    }

    /// Triggers an immediate re-anchor `0x90 0xD7` `TimeAnnounce` aligned to the current live RTP
    /// timestamp (used if video started before the first audio frame arrived).
    pub fn request_reanchor(&self) {
        self.reanchor_flag.store(true, Ordering::Release);
    }

    pub fn packets_sent(&self) -> u64 {
        self.packets_sent.load(Ordering::Acquire)
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            poke_udp_wakeup(self.wake_addr);
            let _ = handle.join();
        }
    }
}

impl Drop for PtpTimeAnnouncer {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clock_sync_machine_ptp_port_override_confirmed_and_explicit_ntp_fallback() {
        // Case 1: Negotiated `"timingProtocol": "PTP"` with `ClockID == 0` (`tvOS 27.2.1` empty
        // `timingPeerList` + `SupportsClockPortMatchingOverride: true` + `0` EventTcp bytes) MUST
        // stay in `TimingMode::Ptp` emitting 28-byte `0x80 0xD7` continuously every 1.0 s (never
        // switching to `0xD4` at 1.5 s!).
        let clock = Arc::new(TimingClock::new(0, 500_000_000));
        let mut sync = ClockSyncMachine::new(Arc::clone(&clock), true, 0);
        assert_eq!(sync.mode(), TimingMode::Ptp);

        sync.start(1_000_000_000, 44_100);
        let first_ptp = sync.poll_datagram().expect("initial PTP 0x90 0xD7");
        assert_eq!(first_ptp.len(), PTP_SYNC_PACKET_LEN);
        assert_eq!(&first_ptp[0..4], &[0x90, PTP_PAYLOAD_TYPE, 0x00, 0x07]);
        let parsed_ptp = unpack_ptp_time_announce(&first_ptp).expect("unpack PTP");
        assert!(parsed_ptp.is_first);
        assert_eq!(parsed_ptp.sequence, PTP_SYNC_FIRST_SEQ_WORD);
        assert_eq!(parsed_ptp.playhead_rtp, 39_690);
        assert_eq!(parsed_ptp.next_rtp, 44_100);
        assert_eq!(
            parsed_ptp.next_rtp.wrapping_sub(parsed_ptp.playhead_rtp),
            LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
        );
        assert_eq!(parsed_ptp.timeline_id, 0);

        for sec in 2..=6u64 {
            let tick_ns = sec * 1_000_000_000;
            assert_eq!(sync.poll_timeout(), Some(tick_ns));
            assert!(!sync.handle_timeout(tick_ns, (sec as u32) * 44_100));
            assert_eq!(sync.mode(), TimingMode::Ptp);
            let ptp_pkt = sync.poll_datagram().expect("periodic PTP 0x80 0xD7");
            assert_eq!(ptp_pkt.len(), PTP_SYNC_PACKET_LEN);
            assert_eq!(&ptp_pkt[0..4], &[0x80, PTP_PAYLOAD_TYPE, 0x00, 0x04]);
            let parsed = unpack_ptp_time_announce(&ptp_pkt).expect("unpack periodic PTP");
            assert!(!parsed.is_first);
            assert_eq!(parsed.sequence, PTP_SYNC_SEQ_WORD);
            assert_eq!(parsed.payload_type, PTP_PAYLOAD_TYPE);
            assert_eq!(
                parsed.next_rtp.wrapping_sub(parsed.playhead_rtp),
                LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
            );
            assert_eq!(parsed.timeline_id, 0);
        }

        // Case 2: Non-zero ClockID arriving on EventTcp (even well after 1.5 s) promotes to PtpConfirmed!
        assert!(sync.on_clock_id_updated(0x0211_2233_4455_0008));
        assert_eq!(sync.mode(), TimingMode::PtpConfirmed);
        assert!(!sync.handle_timeout(7_000_000_000, 7 * 44_100));
        let confirmed_pkt = sync.poll_datagram().expect("confirmed PTP 0x80 0xD7");
        let parsed_confirmed = unpack_ptp_time_announce(&confirmed_pkt).expect("unpack confirmed");
        assert_eq!(parsed_confirmed.timeline_id, 0x0211_2233_4455_0008);

        // Case 3: Explicit `force_ntp_fallback` (when Phase 1 "PTP" SETUP returns non-200 and
        // succeeds on "NTP" retry) emits 20-byte `0xD4` NTP packets.
        let clock_fb = Arc::new(TimingClock::new(0, 0));
        let mut sync_fb = ClockSyncMachine::new(clock_fb, false, 0);
        assert_eq!(sync_fb.mode(), TimingMode::Ntp);
        sync_fb.force_ntp_fallback(1_000_000_000, 44_100);
        sync_fb.start(1_000_000_000, 44_100);
        assert_eq!(sync_fb.mode(), TimingMode::NtpFallback);
        let fallback_ntp = sync_fb
            .poll_datagram()
            .expect("initial fallback NTP 0x90 0xD4");
        assert_eq!(fallback_ntp.len(), NTP_SYNC_PACKET_LEN);
        let parsed_ntp = unpack_ntp_time_announce(&fallback_ntp).expect("unpack NTP");
        assert!(parsed_ntp.is_first);
        assert_eq!(parsed_ntp.payload_type, NTP_PAYLOAD_TYPE);
    }

    #[test]
    fn test_timing_clock_options_tx_zero_anchor_and_missing_feedback_ts_c0_decay() {
        // 1. OPTIONS * sent at `req_tx_ns = Some(0)` (`now_ns == 0`) with 4 ms total RTT and 1 ms proc:
        //    `net_rtt_ns = 3_000_000`, `half_rtt_ns = 1_500_000`, `ms_midpoint_ns = 500_000`.
        let clock = TimingClock::new(0, 0);
        let mut opt_hdrs = BTreeMap::new();
        opt_hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            "500000".to_string(),
        );
        opt_hdrs.insert("x-apple-processingtime".to_string(), "1".to_string());
        assert!(clock.observe_rtsp_headers_at(&opt_hdrs, Some(0), 4_000_000));
        assert_eq!(clock.min_rtt_ns(), Some(3_000_000));
        // Expected anchored receiver time at `t = 4_000_000`:
        // `(500_000 + 1) * 1_000_000 + 500_000 + 1_500_000 = 500_003_000_000 ns`
        assert_eq!(clock.now_ptp_nanos_at(4_000_000), 500_003_000_000);

        // 2. Simulate a 350 ms multi-step cipher-reprobe handshake response with +2.0 ms jitter,
        //    producing a large transient `p_term` (`effective_rate_ppb > 100_000 ppb`), followed
        //    by `POST /feedback` `200 OK` responses that omit `X-Apple-RequestReceivedTimestamp`.
        let mut reprobe_hdrs = BTreeMap::new();
        reprobe_hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            "500352".to_string(),
        );
        reprobe_hdrs.insert("x-apple-processingtime".to_string(), "1".to_string());
        assert!(clock.observe_rtsp_headers_at(&reprobe_hdrs, Some(350_000_000), 354_000_000));
        assert_eq!(
            clock.estimated_rate_ppb(),
            0,
            "sub-1.8s handshake baseline must not pollute freq_ppb"
        );
        assert!(
            clock.effective_rate_ppb() >= 100_000,
            "transient handshake p_term must be active initially, got {}",
            clock.effective_rate_ppb()
        );

        let empty_hdrs = BTreeMap::new();
        let mut prev_ptp = clock.now_ptp_nanos_at(354_000_000);
        for tick in 1..=30u64 {
            let rx_ns = 354_000_000 + tick * 2_000_000_000;
            let pre_ns = clock.now_ptp_nanos_at(rx_ns - 1);
            assert!(!clock.observe_rtsp_headers_at(&empty_hdrs, Some(rx_ns - 3_000_000), rx_ns));
            let post_ns = clock.now_ptp_nanos_at(rx_ns);
            // Exact C^0 continuity: 1 ns advance across rx_ns - 1 -> rx_ns stays strictly monotonic
            // with zero forward/backward cliff jump (`post_ns - pre_ns` == 1 or 2 ns).
            assert!(
                post_ns > pre_ns && post_ns - pre_ns <= 2,
                "C^0 discontinuity at missing-ts feedback tick {tick}: pre={pre_ns}, post={post_ns}"
            );
            assert!(post_ns > prev_ptp);
            prev_ptp = post_ns;
        }
        assert_eq!(
            clock.effective_rate_ppb(),
            0,
            "p_term must decay cleanly to 0"
        );
        assert_eq!(clock.estimated_rate_ppb(), 0);

        // 3. Even if `observe_rtsp_headers_at` is NEVER called again after a handshake `p_term`,
        //    `disciplined_fns_at` coasts at `freq_ppb` past `MAX_PROP_SLEW_HORIZON_NS` (4.0 s) with
        //    exact 0-ns C^0 continuity!
        let clock_uncalled = TimingClock::new(0, 0);
        assert!(clock_uncalled.observe_rtsp_headers_at(&opt_hdrs, Some(0), 4_000_000));
        assert!(clock_uncalled.observe_rtsp_headers_at(
            &reprobe_hdrs,
            Some(350_000_000),
            354_000_000
        ));
        let boundary = 354_000_000 + MAX_PROP_SLEW_HORIZON_NS;
        let b_minus_1 = clock_uncalled.now_ptp_nanos_at(boundary - 1);
        let b_exact = clock_uncalled.now_ptp_nanos_at(boundary);
        let b_plus_1 = clock_uncalled.now_ptp_nanos_at(boundary + 1);
        assert!(b_exact > b_minus_1 && b_exact - b_minus_1 <= 2);
        assert_eq!(b_plus_1 - b_exact, 1);
        assert_eq!(
            clock_uncalled.effective_rate_ppb(),
            0,
            "effective_rate_ppb must report 0 once proportional horizon expires even without observe calls"
        );
        // Across 4 hours (14,400 s) with zero calls, slope is exact 1.000_000_000!
        let four_hours_later = clock_uncalled.now_ptp_nanos_at(boundary + 14_400_000_000_000);
        assert_eq!(four_hours_later - b_exact, 14_400_000_000_000);
        assert_eq!(clock_uncalled.effective_rate_ppb(), 0);

        // 4. When >= 4 streaming `/feedback` updates HAVE established a real crystal skew, temporary
        //    missing-timestamp responses preserve the learned `freq_ppb` while decaying `p_term`.
        let clock_skew = TimingClock::new(0, 0);
        let atv_fast_100ppm = |mono_ns: u64| -> u64 {
            600_000_000_000 + ((mono_ns as u128 * 1_000_100_000) / 1_000_000_000) as u64
        };
        let mut h0 = BTreeMap::new();
        h0.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            (atv_fast_100ppm(1_001_000_000) / 1_000_000).to_string(),
        );
        h0.insert("x-apple-processingtime".to_string(), "1".to_string());
        assert!(clock_skew.observe_rtsp_headers_at(&h0, Some(1_000_000_000), 1_003_000_000));
        for k in 1..=150u64 {
            let rx = 1_003_000_000 + k * 2_000_000_000;
            let tx = rx - 3_000_000;
            let mut hk = BTreeMap::new();
            hk.insert(
                "x-apple-requestreceivedtimestamp".to_string(),
                (atv_fast_100ppm(tx + 1_000_000) / 1_000_000).to_string(),
            );
            hk.insert("x-apple-processingtime".to_string(), "1".to_string());
            assert!(clock_skew.observe_rtsp_headers_at(&hk, Some(tx), rx));
        }
        let learned = clock_skew.estimated_rate_ppb();
        assert!((learned - 100_000).abs() < 6_000, "learned={learned}");
        for k in 151..=180u64 {
            let rx = 1_003_000_000 + k * 2_000_000_000;
            assert!(!clock_skew.observe_rtsp_headers_at(&empty_hdrs, Some(rx - 3_000_000), rx));
        }
        assert_eq!(
            clock_skew.estimated_rate_ppb(),
            learned,
            "confirmed crystal skew must be preserved across missing-timestamp responses"
        );
        assert_eq!(clock_skew.effective_rate_ppb(), learned);
    }

    #[test]
    fn test_24_hour_extreme_opposite_skew_and_u32_rtp_wraparound_stability() {
        // 24-hour (86,400 s = 10,800,000 audio quanta) simulation with:
        // - Receiver hardware clock running +150 ppm FAST relative to sender CLOCK_MONOTONIC
        // - Sender audio hardware oscillator running -150 ppm SLOW relative to sender CLOCK_MONOTONIC
        //   (combined -300 ppm = -13.23 samples/s relative to receiver PTP!)
        // - Starting RTP timestamp 50,000,000 samples below u32::MAX so RFC 3550 u32 wraparound
        //   occurs ~18.9 minutes into the session!
        // - Periodic 80 ms asymmetric Wi-Fi RTT spikes every 2 minutes!
        let clock_id = 0x0211_2233_4455_0008;
        let clock = Arc::new(TimingClock::new(clock_id, 0));
        let mut sync = ClockSyncMachine::new(Arc::clone(&clock), true, clock_id);

        let atv_epoch_ns: u128 = 500_000_000_000_000; // ~5.78 days receiver uptime
        let true_atv_ns = |mono_ns: u64| -> u64 {
            // +150 ppm receiver clock vs sender monotonic
            (atv_epoch_ns + ((mono_ns as u128) * 1_000_150_000) / 1_000_000_000) as u64
        };

        // Initial Phase 1 SETUP anchor at t = 1.0 s (2 ms symmetric LAN RTT, 1 ms proc)
        let t0: u64 = 1_000_000_000;
        let setup_tx = t0 - 3_000_000;
        let setup_recv_ms = (true_atv_ns(setup_tx + 1_000_000) / 1_000_000).to_string();
        let mut init_hdrs = BTreeMap::new();
        init_hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            setup_recv_ms,
        );
        init_hdrs.insert("x-apple-processingtime".to_string(), "1".to_string());
        assert!(clock.observe_rtsp_headers_at(&init_hdrs, Some(setup_tx), t0));

        let rtp_start: u32 = u32::MAX - 50_000_000;
        sync.start(t0, rtp_start);
        let init_pkt = unpack_ptp_time_announce(&sync.poll_datagram().expect("init ptp"))
            .expect("unpack init");
        assert!(init_pkt.is_first);
        assert_eq!(
            init_pkt.playhead_rtp,
            rtp_start.wrapping_sub(LOW_LATENCY_PLAYOUT_LEAD_SAMPLES)
        );

        let mut prev_ptp_out = init_pkt.ptp_nanos;
        let mut prev_playhead = init_pkt.playhead_rtp;
        let mut saw_u32_wrap = false;

        // Simulate 86,400 seconds (24 full hours)
        for sec in 1..=86_400u64 {
            let now_ns = t0 + sec * 1_000_000_000;

            // Every 2 seconds, feed simulated POST /feedback response headers
            if sec.is_multiple_of(2) {
                let is_spike = sec.is_multiple_of(120);
                let up_delay_ns = 1_000_000 + ((sec * 137_911) % 800_000);
                let down_delay_ns = if is_spike {
                    80_000_000 // 80 ms asymmetric Wi-Fi retransmit spike!
                } else {
                    1_000_000 + ((sec * 271_828) % 800_000)
                };
                let proc_ms = 1u64;
                let total_rtt_ns = up_delay_ns + proc_ms * 1_000_000 + down_delay_ns;
                let tx_ns = now_ns - total_rtt_ns;
                let recv_atv_ms = true_atv_ns(tx_ns + up_delay_ns) / 1_000_000;
                let mut hdrs = BTreeMap::new();
                hdrs.insert(
                    "x-apple-requestreceivedtimestamp".to_string(),
                    recv_atv_ms.to_string(),
                );
                hdrs.insert("x-apple-processingtime".to_string(), proc_ms.to_string());
                assert!(clock.observe_rtsp_headers_at(&hdrs, Some(tx_ns), now_ns));
            }

            // Audio oscillator runs at 44,100 * (1 - 150 ppm) = 44,093.385 samples per sender second
            let audio_samples_elapsed = (((sec as u128) * 44_093_385) / 1_000) as u64;
            let raw_rtp = rtp_start.wrapping_add((audio_samples_elapsed & 0xFFFF_FFFF) as u32);

            assert!(!sync.handle_timeout(now_ns, raw_rtp));
            let pkt = unpack_ptp_time_announce(&sync.poll_datagram().expect("periodic ptp"))
                .expect("unpack periodic");
            assert!(!pkt.is_first, "zero mid-stream 0x90 resets allowed");

            // 1. TimingClock never steps backwards
            assert!(
                pkt.ptp_nanos > prev_ptp_out,
                "TimingClock stepped backwards at sec={sec}: {} <= {}",
                pkt.ptp_nanos,
                prev_ptp_out
            );

            // 2. Modular u32 playhead step stays within 44,100 +/- 15 samples across all 86,400 ticks
            //    (including exact u32 wraparound!)
            if pkt.playhead_rtp < prev_playhead {
                saw_u32_wrap = true;
            }
            let step_samples = pkt.playhead_rtp.wrapping_sub(prev_playhead) as i32;
            assert!(
                (step_samples - 44_100).abs() <= 15,
                "TimeAnnounce step out of +/-15 bound at sec={sec}: step={step_samples}"
            );

            // 3. True receiver playout cushion for current audio sample stays within 100 ms +/- 5 ms!
            let lead_samples_i64 = (raw_rtp.wrapping_sub(pkt.playhead_rtp) as i32) as i64;
            let lead_ns = (lead_samples_i64 as i128 * 1_000_000_000) / 44_100;
            let target_dac_atv_ns = pkt.ptp_nanos as i128 + lead_ns;
            let actual_atv_ns = true_atv_ns(now_ns) as i128;
            let cushion_ns = target_dac_atv_ns - actual_atv_ns;
            assert!(
                (95_000_000..=105_000_000).contains(&cushion_ns),
                "receiver playout cushion drifted outside 100ms +/- 5ms at sec={sec}: {:.3} ms",
                cushion_ns as f64 / 1e6
            );

            // 4. Video PTS mapping (`video_ntp_compact_for_pts`, `bit 63 == 0`) remains smooth and
            //    accurate while `ntp_compact_for_pts` stays in RFC 5905 `1900`-epoch (`+2,208,988,800 s`).
            let v_ntp = clock.video_ntp_compact_for_pts(now_ns);
            assert_eq!(v_ntp >> 63, 0, "video network_time bit 63 must be 0");
            let v_ns = ptp_nanoseconds_from_compact(v_ntp) as i128;
            assert!(
                (v_ns - actual_atv_ns).abs() < 3_000_000,
                "video PTS drifted > 3ms from receiver clock at sec={sec}"
            );
            let d4_ntp = clock.ntp_compact_for_pts(now_ns);
            assert_eq!(
                (d4_ntp >> 32).saturating_sub(v_ntp >> 32),
                NTP_EPOCH_OFFSET_SECS
            );

            prev_ptp_out = pkt.ptp_nanos;
            prev_playhead = pkt.playhead_rtp;
        }

        assert!(
            saw_u32_wrap,
            "test must exercise u32 RTP timestamp wraparound"
        );
        // Learned servo rate must closely match +150,000 ppb (+150 ppm)
        let learned_ppb = clock.estimated_rate_ppb();
        assert!(
            (learned_ppb - 150_000).abs() < 5_000,
            "expected learned rate near +150,000 ppb, got {learned_ppb}"
        );
    }

    #[test]
    fn test_ntp_timing_request_0xd2_to_0xd3_response_packing() {
        let origin_ts: u64 = 0xE9A1_B2C3_D4E5_F607;
        let rx_ts: u64 = 0xE9A1_B2C4_0000_1111;
        let tx_ts: u64 = 0xE9A1_B2C4_0000_2222;
        for (pt, seq) in [
            (0xD2u8, 0x0000u16),
            (0xD2u8, 0x0001u16),
            (0xD2u8, 0x0007u16),
            (0x52u8, 0x1234u16),
            (0xD2u8, 0xFFFFu16),
        ] {
            let mut req = [0u8; 32];
            req[0] = 0x80;
            req[1] = pt;
            req[2..4].copy_from_slice(&seq.to_be_bytes());
            req[24..32].copy_from_slice(&origin_ts.to_be_bytes());

            let resp = pack_ntp_timing_response(&req, rx_ts, tx_ts).expect("valid 0xD2/0x52");
            assert_eq!(resp[0], 0x80);
            assert_eq!(resp[1], NTP_TIMING_RESP_PAYLOAD_TYPE);
            assert_eq!(
                &resp[2..4],
                &seq.to_be_bytes(),
                "0xD3 must echo exact 16-bit sequence number from 0xD2/0x52 request"
            );
            assert_eq!(&resp[4..8], &[0, 0, 0, 0]);
            assert_eq!(&resp[8..16], &origin_ts.to_be_bytes());
            assert_eq!(&resp[16..24], &rx_ts.to_be_bytes());
            assert_eq!(&resp[24..32], &tx_ts.to_be_bytes());
        }

        // Non-0xD2 datagrams (such as 8B 0xD5 NACK) return None
        assert!(pack_ntp_timing_response(&[0x80, 0xD5, 0, 2, 0, 1, 0, 1], rx_ts, tx_ts).is_none());
    }

    #[test]
    fn test_brave_hls_wifi_burst_asymmetry_at_5_to_10_minutes_never_whips_clock_rate() {
        // Reproduces the exact live `Linux host -> 192.0.2.55` streaming profile (`minrtt = 3.84 ms`,
        // `srtt = 15.65 ms`, `rttvar = 11.01 ms`) across 15 minutes (900 s):
        // - Apple TV clock (`0x0211223344550008`) runs -28 ppm slower than sender CLOCK_MONOTONIC
        // - Sender audio hardware runs +62 ppm faster than sender CLOCK_MONOTONIC (+90 ppm combined)
        // - Every 4–8 seconds (especially intense from t = 300 s..600 s = 5..10 min when ABR steps
        //   up to high-bitrate movie segments), Brave HLS/DASH segment downloads inject 8–42 ms of
        //   one-way downlink queueing on Wi-Fi!
        let clock_id = 0x0211_2233_4455_0008;
        let clock = Arc::new(TimingClock::new(clock_id, 0));
        let mut sync = ClockSyncMachine::new(Arc::clone(&clock), true, clock_id);

        let atv_epoch_ns: u128 = 620_000_000_000_000;
        let true_atv_ns = |mono_ns: u64| -> u64 {
            (atv_epoch_ns + ((mono_ns as u128) * 999_972_000) / 1_000_000_000) as u64
        };

        let t0: u64 = 1_000_000_000;
        let setup_tx = t0 - 4_840_000; // 1.92 ms up + 1.0 ms proc + 1.92 ms down (`net_rtt = 3.84 ms`)
        let setup_recv_ms = (true_atv_ns(setup_tx + 1_920_000) / 1_000_000).to_string();
        let mut init_hdrs = BTreeMap::new();
        init_hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            setup_recv_ms,
        );
        init_hdrs.insert("x-apple-processingtime".to_string(), "1".to_string());
        assert!(clock.observe_rtsp_headers_at(&init_hdrs, Some(setup_tx), t0));

        let rtp_start: u32 = 44_100;
        sync.start(t0, rtp_start);
        let init_pkt = unpack_ptp_time_announce(&sync.poll_datagram().expect("init ptp"))
            .expect("unpack init");
        let mut prev_ptp = init_pkt.ptp_nanos;
        let mut prev_playhead = init_pkt.playhead_rtp;

        for sec in 1..=900u64 {
            let now_ns = t0 + sec * 1_000_000_000;

            if sec.is_multiple_of(2) {
                let tick = sec / 2;
                let up_ns = 1_900_000 + ((tick * 173_333) % 350_000);
                // Heavy asymmetric HLS/DASH downlink bursts during 5..10 min (`300..=600 s`):
                // 3 out of every 4 ticks suffer 9..38 ms of one-way downlink queueing (which used
                // to pass under the old +15 ms filter and whip rate by ±150..270 ppm!).
                let down_ns = if (300..=600).contains(&sec) && !tick.is_multiple_of(4) {
                    9_000_000 + ((tick * 7_919_000) % 29_000_000)
                } else if tick.is_multiple_of(3) {
                    11_500_000 // regular 4-6 s HLS chunk burst outside 5-10 min window
                } else {
                    1_900_000 + ((tick * 291_111) % 450_000)
                };
                let proc_ms = 1u64;
                let tx_ns = now_ns - (up_ns + proc_ms * 1_000_000 + down_ns);
                let recv_ms = true_atv_ns(tx_ns + up_ns) / 1_000_000;
                let mut hdrs = BTreeMap::new();
                hdrs.insert(
                    "x-apple-requestreceivedtimestamp".to_string(),
                    recv_ms.to_string(),
                );
                hdrs.insert("x-apple-processingtime".to_string(), "1".to_string());
                assert!(clock.observe_rtsp_headers_at(&hdrs, Some(tx_ns), now_ns));
            }

            let audio_samples = (((sec as u128) * 44_102_734) / 1_000) as u32;
            let raw_rtp = rtp_start.wrapping_add(audio_samples);
            assert!(!sync.handle_timeout(now_ns, raw_rtp));
            let pkt = unpack_ptp_time_announce(&sync.poll_datagram().expect("periodic ptp"))
                .expect("unpack periodic");
            assert!(!pkt.is_first);
            assert!(pkt.ptp_nanos > prev_ptp);

            let ptp_step_ns = pkt.ptp_nanos - prev_ptp;
            let playhead_step = pkt.playhead_rtp.wrapping_sub(prev_playhead) as i32;
            if (300..=900).contains(&sec) {
                // During the 5–15 minute movie window, PTP clock rate must NEVER whip > ±60 ppm
                // around the true -28 ppm crystal rate (`999,972,000 ns/s`)!
                let rate_err_ns = (ptp_step_ns as i64 - 999_972_000).abs();
                assert!(
                    rate_err_ns <= 60_000,
                    "HLS burst whipped PTP step rate by {} ppb at sec={sec}",
                    rate_err_ns
                );
                assert!(
                    (playhead_step - 44_104).abs() <= 4,
                    "playhead step jittered at sec={sec}: {playhead_step}"
                );
                let learned_ppb = clock.estimated_rate_ppb();
                assert!(
                    (learned_ppb - (-28_000)).abs() <= 4_000,
                    "learned crystal rate corrupted by HLS asymmetry at sec={sec}: {learned_ppb} ppb"
                );
            }

            let rtp_lead = (raw_rtp.wrapping_sub(pkt.playhead_rtp) as i32) as i128;
            let target_dac_ns = pkt.ptp_nanos as i128 + (rtp_lead * 1_000_000_000) / 44_100;
            let cushion_ns = target_dac_ns - true_atv_ns(now_ns) as i128;
            assert!(
                (97_000_000..=103_000_000).contains(&cushion_ns),
                "DAC cushion drifted outside 100ms +/- 3ms at sec={sec}: {:.3} ms",
                cushion_ns as f64 / 1e6
            );

            prev_ptp = pkt.ptp_nanos;
            prev_playhead = pkt.playhead_rtp;
        }
    }

    #[test]
    fn test_timing_clock_slow_handshake_intermittent_missing_ts_roam_and_epoch_jump() {
        let empty_hdrs = BTreeMap::new();

        // 1. Slow multi-step handshakes (`2.75 s` and `5.70 s` with 4 rapid post-baseline replies
        //    carrying +3 ms jitter) followed by 4 HOURS of timestamp-free `/feedback` MUST NOT
        //    leave any frozen `freq_ppb` or `p_term_ppb` drift!
        for handshake_steps_ms in [
            [1_850u64, 2_150, 2_450, 2_750],
            [4_200u64, 4_700, 5_200, 5_700],
        ] {
            let clock = TimingClock::new(0, 0);
            let base_atv_ns = 800_000_000_000u64;
            let mut h_opt = BTreeMap::new();
            h_opt.insert(
                "x-apple-requestreceivedtimestamp".to_string(),
                ((base_atv_ns + 1_000_000) / 1_000_000).to_string(),
            );
            h_opt.insert("x-apple-processingtime".to_string(), "1".to_string());
            assert!(clock.observe_rtsp_headers_at(&h_opt, Some(0), 3_000_000));

            for step_ms in handshake_steps_ms {
                let rx_ns = step_ms * 1_000_000;
                let tx_ns = rx_ns - 3_000_000;
                let jittered_recv_ms = (base_atv_ns + tx_ns + 1_000_000) / 1_000_000 + 3;
                let mut hs = BTreeMap::new();
                hs.insert(
                    "x-apple-requestreceivedtimestamp".to_string(),
                    jittered_recv_ms.to_string(),
                );
                hs.insert("x-apple-processingtime".to_string(), "1".to_string());
                assert!(clock.observe_rtsp_headers_at(&hs, Some(tx_ns), rx_ns));
            }

            let stream_start_ns = handshake_steps_ms[3] * 1_000_000;
            let mut prev = clock.now_ptp_nanos_at(stream_start_ns);
            for tick in 1..=7_200u64 {
                let rx_ns = stream_start_ns + tick * 2_000_000_000;
                let pre = clock.now_ptp_nanos_at(rx_ns - 1);
                assert!(!clock.observe_rtsp_headers_at(
                    &empty_hdrs,
                    Some(rx_ns - 3_000_000),
                    rx_ns
                ));
                let post = clock.now_ptp_nanos_at(rx_ns);
                assert!(
                    post > pre && post - pre <= 2,
                    "C^0 jump: pre={pre}, post={post}"
                );
                assert!(post > prev);
                prev = post;
            }
            assert_eq!(
                clock.estimated_rate_ppb(),
                0,
                "unconfirmed handshake freq_ppb must decay to 0"
            );
            assert_eq!(
                clock.effective_rate_ppb(),
                0,
                "effective_rate_ppb must decay to 0"
            );
            let end_ns = stream_start_ns + 14_400_000_000_000;
            let true_end_atv_ns = base_atv_ns + end_ns;
            let err_after_4h_ns =
                (clock.now_ptp_nanos_at(end_ns) as i128 - true_end_atv_ns as i128).abs();
            assert!(
                err_after_4h_ns <= 3_500_000,
                "4-hour slow-handshake error must stay <= 3.5 ms, got {:.3} ms",
                err_after_4h_ns as f64 / 1e6
            );
        }

        // 2. An untimestamped RTSP reply (`SET_PARAMETER`) arriving 50 ms before a scheduled 2.0 s
        //    timestamped `/feedback` MUST NOT clobber `last_ts_local_ns` or drop the `/feedback`!
        //    Furthermore, 1-in-3 intermittent timestamped `/feedback` across +100 ppm crystal skew,
        //    a 60 s AP roam (+7 ms RTT shift), and a +5.0 s receiver epoch jump must stay C^0
        //    monotonic and lock +100 ppm accurately!
        let clock_int = TimingClock::new(0, 0);
        let mut epoch_offset_ns: u128 = 900_000_000_000;
        let atv_100ppm = |mono_ns: u64, epoch_ns: u128| -> u64 {
            (epoch_ns + ((mono_ns as u128) * 1_000_100_000) / 1_000_000_000) as u64
        };

        let mut h0 = BTreeMap::new();
        h0.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            (atv_100ppm(1_001_000_000, epoch_offset_ns) / 1_000_000).to_string(),
        );
        h0.insert("x-apple-processingtime".to_string(), "1".to_string());
        assert!(clock_int.observe_rtsp_headers_at(&h0, Some(1_000_000_000), 1_003_000_000));

        let mut prev_ptp = clock_int.now_ptp_nanos_at(1_003_000_000);
        for tick in 1..=240u64 {
            let rx_ns = 1_003_000_000 + tick * 2_000_000_000;
            // Inject an untimestamped SET_PARAMETER reply 50 ms BEFORE every timestamped tick!
            if tick.is_multiple_of(3) {
                let pre_un_ts = rx_ns - 50_000_000;
                assert!(!clock_int.observe_rtsp_headers_at(
                    &empty_hdrs,
                    Some(pre_un_ts - 3_000_000),
                    pre_un_ts
                ));
            }

            if tick == 180 {
                // +5.0 s receiver clock epoch jump!
                epoch_offset_ns += 5_000_000_000;
            }

            // AP roam at tick >= 90 shifts symmetric one-way delay from 1.0 ms (`net_rtt = 2 ms`)
            // to 4.5 ms (`net_rtt = 9 ms`, > +5 ms above initial 2 ms min_rtt).
            let one_way_ns = if tick >= 90 {
                4_500_000u64
            } else {
                1_000_000u64
            };
            let tx_ns = rx_ns - (2 * one_way_ns + 1_000_000);

            let pre = clock_int.now_ptp_nanos_at(rx_ns - 1);
            if tick.is_multiple_of(3) || (90..=185).contains(&tick) {
                let mut hk = BTreeMap::new();
                hk.insert(
                    "x-apple-requestreceivedtimestamp".to_string(),
                    (atv_100ppm(tx_ns + one_way_ns, epoch_offset_ns) / 1_000_000).to_string(),
                );
                hk.insert("x-apple-processingtime".to_string(), "1".to_string());
                assert!(clock_int.observe_rtsp_headers_at(&hk, Some(tx_ns), rx_ns));
            } else {
                assert!(!clock_int.observe_rtsp_headers_at(&empty_hdrs, Some(tx_ns), rx_ns));
            }
            let post = clock_int.now_ptp_nanos_at(rx_ns);
            assert!(
                post > pre,
                "monotonicity violated at tick {tick}: pre={pre}, post={post}"
            );
            if tick != 180 {
                assert!(
                    post - pre <= 2,
                    "unexpected phase jump outside epoch re-anchor at tick {tick}: {} ns",
                    post - pre
                );
            }
            assert!(post > prev_ptp);
            prev_ptp = post;
        }

        let learned = clock_int.estimated_rate_ppb();
        assert!(
            (learned - 100_000).abs() <= 8_000,
            "1-in-3 intermittent timestamps + 50ms pre-SET_PARAMETER + AP roam must still lock +100 ppm, got {learned}"
        );
    }

    #[test]
    fn test_ntp_compact_unanchored_to_anchored_transition_and_sender_master_coherence() {
        // 1. Unanchored -> anchored transition in `"PTP"` mode (`!sender_master`):
        //    - `now_ptp_nanos_at` preserves `base_receiver_ns + elapsed_ns` when unanchored (`0 -> 1`, `100ms -> 100ms`).
        //    - `now_ntp_compact_at` / `ntp_compact_for_pts` stay strictly in the RFC 5905 `1900`-epoch
        //      domain (`(NTP_EPOCH_OFFSET_SECS << 32) + ...`) in BOTH unanchored and anchored modes.
        //    - `now_video_ntp_compact_at` / `video_ntp_compact_for_pts` stay strictly in the boot-relative /
        //      receiver-uptime domain (`bit 63 == 0`, NEVER adding `NTP_EPOCH_OFFSET_SECS`), and never
        //      get contaminated by `last_ntp` or clamp when anchoring to `< SENDER_BOOT_OFFSET_SECS` uptime!
        let clock = TimingClock::new(0, 0);
        assert_eq!(clock.now_ptp_nanos_at(100_000_000), 100_000_000);
        let unanchored_ntp = clock.now_ntp_compact_at(100_000_000);
        let unanchored_vid = clock.now_video_ntp_compact_at(100_000_000);
        let unanchored_vid_pts = clock.video_ntp_compact_for_pts(100_000_000);
        assert_eq!(
            unanchored_ntp >> 32,
            NTP_EPOCH_OFFSET_SECS + SENDER_BOOT_OFFSET_SECS
        );
        assert_eq!(unanchored_vid >> 32, SENDER_BOOT_OFFSET_SECS);
        assert_eq!(unanchored_vid >> 63, 0);
        assert_eq!(unanchored_vid_pts >> 63, 0);
        assert!(unanchored_vid.abs_diff(unanchored_vid_pts) <= 2);

        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            "500000000".to_string(), // 500,000.000 s receiver uptime
        );
        hdrs.insert("x-apple-processingtime".to_string(), "1".to_string());
        assert!(clock.observe_rtsp_headers_at(&hdrs, Some(198_000_000), 200_000_000));
        assert!(clock.is_anchored());

        let anchored_ntp_1 = clock.now_ntp_compact_at(200_000_000);
        let anchored_ntp_2 = clock.now_ntp_compact_at(1_200_000_000);
        let anchored_d4_pts = clock.ntp_compact_for_pts(1_200_000_000);
        let anchored_vid_1 = clock.now_video_ntp_compact_at(200_000_000);
        let anchored_vid_2 = clock.now_video_ntp_compact_at(1_200_000_000);
        let video_ntp_2 = clock.video_ntp_compact_for_pts(1_200_000_000);
        assert_eq!(anchored_ntp_1 >> 32, NTP_EPOCH_OFFSET_SECS + 500_000);
        assert_eq!(anchored_ntp_2 >> 32, NTP_EPOCH_OFFSET_SECS + 500_001);
        assert!(anchored_ntp_2.abs_diff(anchored_d4_pts) < (1u64 << 20));
        assert_eq!(anchored_vid_1 >> 32, 500_000);
        assert_eq!(anchored_vid_2 >> 32, 500_001);
        assert_eq!(anchored_vid_1 >> 63, 0);
        assert_eq!(anchored_vid_2 >> 63, 0);
        assert_eq!(video_ntp_2 >> 63, 0);
        assert!(anchored_vid_2.abs_diff(video_ntp_2) < (1u64 << 20));
        assert_eq!(
            (anchored_ntp_2 >> 32) - (anchored_vid_2 >> 32),
            NTP_EPOCH_OFFSET_SECS
        );

        // Freshly rebooted receiver (`50.000 s < SENDER_BOOT_OFFSET_SECS = 1_000 s`) must also
        // switch both `last_ntp` and `last_video_compact` cleanly down to `50 s` without clamping!
        let rebooted_clock = TimingClock::new(0, 0);
        let pre_ntp = rebooted_clock.now_ntp_compact_at(50_000_000);
        let pre_vid = rebooted_clock.now_video_ntp_compact_at(50_000_000);
        assert_eq!(
            pre_ntp >> 32,
            NTP_EPOCH_OFFSET_SECS + SENDER_BOOT_OFFSET_SECS
        );
        assert_eq!(pre_vid >> 32, SENDER_BOOT_OFFSET_SECS);
        let mut reboot_hdrs = BTreeMap::new();
        reboot_hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            "50000".to_string(), // 50.000 s receiver uptime
        );
        assert!(rebooted_clock.observe_rtsp_headers_at(
            &reboot_hdrs,
            Some(98_000_000),
            100_000_000
        ));
        assert_eq!(
            rebooted_clock.now_ntp_compact_at(100_000_000) >> 32,
            NTP_EPOCH_OFFSET_SECS + 50
        );
        let post_reboot_vid = rebooted_clock.now_video_ntp_compact_at(100_000_000);
        assert_eq!(post_reboot_vid >> 32, 50);
        assert_eq!(post_reboot_vid >> 63, 0);

        // 2. In `"NTP"` sender-master mode (`set_sender_master(true)`):
        //    - `timeline_id` is cleared to `0` and cannot be overwritten while `is_sender_master()`.
        //    - `TimingClock` never anchors or slews against receiver RTSP headers.
        //    - `now_ptp_nanos_at(t)` == `(1_000 s + t)` (starts well above `0` at `t == 0`).
        //    - `0xD3`/`0xD4` (`now_ntp_compact_at` / `ntp_compact_for_pts`) equal
        //      `((2_208_988_800 + 1_000) << 32) + compact(t)`, while `streamType = 110` video
        //      `network_time` (`now_video_ntp_compact_at` / `video_ntp_compact_for_pts`) equals
        //      `(1_000 << 32) + compact(t)` (`bit 63 == 0`), matching to `0.000 s` after
        //      subtracting `2_208_988_800`!
        let master_clock = TimingClock::new(0x1122_3344_5566_7788, 0);
        assert_eq!(master_clock.timeline_id(), 0x1122_3344_5566_7788);
        master_clock.set_sender_master(true);
        assert!(master_clock.is_sender_master());
        assert_eq!(master_clock.timeline_id(), 0);
        master_clock.set_timeline_id(0xDEAD_BEEF_CAFE_BABE);
        assert_eq!(
            master_clock.timeline_id(),
            0,
            "NTP master clock must reject non-zero timeline_id updates"
        );
        assert!(!master_clock.observe_rtsp_headers_at(&hdrs, Some(198_000_000), 200_000_000));
        assert!(!master_clock.is_anchored());
        assert_eq!(master_clock.estimated_rate_ppb(), 0);
        assert_eq!(master_clock.effective_rate_ppb(), 0);

        assert_eq!(
            master_clock.now_ptp_nanos_at(0),
            SENDER_BOOT_OFFSET_SECS * 1_000_000_000
        );
        let t_ns = 12_500_000_000u64; // 12.5 s
        assert_eq!(
            master_clock.now_ptp_nanos_at(t_ns),
            SENDER_BOOT_OFFSET_SECS * 1_000_000_000 + t_ns
        );
        let d3_ntp = master_clock.now_ntp_compact_at(t_ns);
        let d4_ntp = master_clock.ntp_compact_for_pts(t_ns);
        let vid_now = master_clock.now_video_ntp_compact_at(t_ns);
        let vid_pts = master_clock.video_ntp_compact_for_pts(t_ns);
        assert_eq!(
            d3_ntp >> 32,
            NTP_EPOCH_OFFSET_SECS + SENDER_BOOT_OFFSET_SECS + 12
        );
        assert_eq!(d3_ntp >> 63, 1);
        assert!(d3_ntp.abs_diff(d4_ntp) <= 2);
        assert_eq!(vid_now >> 32, SENDER_BOOT_OFFSET_SECS + 12);
        assert_eq!(vid_now >> 63, 0);
        assert_eq!(vid_pts >> 63, 0);
        assert!(vid_now.abs_diff(vid_pts) <= 2);
        assert_eq!((d3_ntp >> 32) - (vid_now >> 32), NTP_EPOCH_OFFSET_SECS);
        assert!(
            (d3_ntp - (NTP_EPOCH_OFFSET_SECS << 32)).abs_diff(vid_pts) <= 2,
            "0xD3/0xD4 minus RFC 5905 1900-epoch offset must equal video network_time to <= 2 LSBs"
        );
    }

    #[test]
    fn test_ntp_timing_responder_and_announcer_0xd4_loopback() {
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);

        let mut responder =
            NtpTimingResponder::bind_and_start(false, Arc::clone(&clock)).expect("bind responder");
        let timing_port = responder.local_port();
        assert!(timing_port > 0);

        let probe_sock_a = UdpSocket::bind("127.0.0.1:0").expect("bind probe A");
        let probe_sock_b = UdpSocket::bind("127.0.0.1:0").expect("bind probe B");
        probe_sock_a
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("timeout A");
        probe_sock_b
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("timeout B");

        // Short/malformed packet must be ignored
        probe_sock_a
            .send_to(&[0x80, 0xD2, 0x00], ("127.0.0.1", timing_port))
            .expect("send short");

        for round in 0..8u16 {
            for (idx, (sock, pt)) in [(&probe_sock_a, 0xD2u8), (&probe_sock_b, 0x52u8)]
                .into_iter()
                .enumerate()
            {
                let seq = round * 2 + idx as u16 + 1;
                let mut req = [0u8; 32];
                req[0] = 0x80;
                req[1] = pt;
                req[2..4].copy_from_slice(&seq.to_be_bytes());
                let t1 = 0x83AA_7E88_1234_5678u64 + seq as u64;
                req[24..32].copy_from_slice(&t1.to_be_bytes());
                sock.send_to(&req, ("127.0.0.1", timing_port))
                    .expect("send 0xD2/0x52");

                let mut resp = [0u8; 64];
                let (n, from) = sock.recv_from(&mut resp).expect("recv 0xD3");
                assert_eq!(from.port(), timing_port);
                assert_eq!(n, 32);
                assert_eq!(resp[1], NTP_TIMING_RESP_PAYLOAD_TYPE);
                assert_eq!(&resp[2..4], &seq.to_be_bytes());
                assert_eq!(&resp[8..16], &t1.to_be_bytes());
                let t2 = u64::from_be_bytes(resp[16..24].try_into().expect("8B"));
                let t3 = u64::from_be_bytes(resp[24..32].try_into().expect("8B"));
                assert!(t2 >> 32 >= NTP_EPOCH_OFFSET_SECS);
                assert!(t3 > t2, "0xD3 must guarantee strictly monotonic T3 > T2");
                // Must be visible immediately upon UDP delivery without needing `responder.stop()`!
                assert_eq!(responder.responses_sent(), u64::from(seq));
            }
        }
        assert_eq!(responder.responses_sent(), 16);
        responder.stop();

        // Also verify PtpTimeAnnouncer in `use_ptp = false` mode emits 20-byte `0xD4` packets
        let rx_ctrl = UdpSocket::bind("127.0.0.1:0").expect("bind rx ctrl");
        rx_ctrl
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("timeout ctrl");
        let tx_ctrl = UdpSocket::bind("127.0.0.1:0").expect("bind tx ctrl");
        let live_rtp = Arc::new(AtomicU32::new(48_000));
        let mut announcer = PtpTimeAnnouncer::start_with_mode_and_rate(
            tx_ctrl,
            rx_ctrl.local_addr().expect("rx addr"),
            clock,
            Duration::from_millis(40),
            Some(live_rtp),
            None,
            false,
            48_000,
        )
        .expect("start NTP announcer");

        let mut d4_buf = [0u8; 64];
        let (n0, _) = rx_ctrl.recv_from(&mut d4_buf).expect("recv initial 0xD4");
        assert_eq!(n0, NTP_SYNC_PACKET_LEN);
        assert_eq!(&d4_buf[0..4], &[0x90, NTP_PAYLOAD_TYPE, 0x00, 0x07]);
        let p0 = unpack_ntp_time_announce(&d4_buf[..n0]).expect("unpack initial 0xD4");
        assert!(p0.is_first);
        assert_eq!(p0.sequence, PTP_SYNC_FIRST_SEQ_WORD);
        assert_eq!(
            p0.playhead_rtp,
            48_000 - LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K
        );
        assert_eq!(p0.next_rtp, 48_000);
        assert_eq!(
            p0.next_rtp.wrapping_sub(p0.playhead_rtp),
            LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K
        );

        let (n1, _) = rx_ctrl.recv_from(&mut d4_buf).expect("recv periodic 0xD4");
        assert_eq!(n1, NTP_SYNC_PACKET_LEN);
        assert_eq!(&d4_buf[0..4], &[0x80, NTP_PAYLOAD_TYPE, 0x00, 0x04]);
        let p1 = unpack_ntp_time_announce(&d4_buf[..n1]).expect("unpack periodic 0xD4");
        assert!(!p1.is_first);
        assert_eq!(p1.sequence, PTP_SYNC_SEQ_WORD);
        assert_eq!(
            p1.next_rtp.wrapping_sub(p1.playhead_rtp),
            LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K
        );
        assert!(p1.ntp_compact >= p0.ntp_compact);
        announcer.stop();
    }

    #[test]
    fn test_pack_ntp_0xd4_and_ptp_0xd7_wire_bytes_seq_words_and_next_rtp_wraparound() {
        for (sr, lead) in [
            (44_100u32, LOW_LATENCY_PLAYOUT_LEAD_SAMPLES),
            (48_000u32, LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K),
        ] {
            for next_rtp in [
                sr,
                0u32,
                100u32,
                u32::MAX,
                (u32::MAX - 1_000).wrapping_add(lead),
            ] {
                let playhead_rtp = next_rtp.wrapping_sub(lead);
                let ntp_ts: u64 = 0x83AA_7FC8_1234_5678;
                let ptp_ns: u64 = 123_456_789_012;
                let tl_id: u64 = 0x0211_2233_4455_0008;

                // Initial (`is_first == true`): `[0x90, PT, 0x00, 0x07, playhead_rtp, ts, next_rtp, ...]`
                let d4_first = pack_ntp_time_announce(playhead_rtp, ntp_ts, next_rtp, true);
                assert_eq!(d4_first.len(), 20);
                assert_eq!(&d4_first[0..4], &[0x90, 0xD4, 0x00, 0x07]);
                assert_eq!(&d4_first[4..8], &playhead_rtp.to_be_bytes());
                assert_eq!(&d4_first[8..16], &ntp_ts.to_be_bytes());
                assert_eq!(&d4_first[16..20], &next_rtp.to_be_bytes());
                let u_d4_first = unpack_ntp_time_announce(&d4_first).expect("unpack 0x90 0xD4");
                assert!(u_d4_first.is_first);
                assert_eq!(u_d4_first.sequence, PTP_SYNC_FIRST_SEQ_WORD);
                assert_eq!(u_d4_first.playhead_rtp, playhead_rtp);
                assert_eq!(u_d4_first.next_rtp, next_rtp);
                assert_eq!(
                    u_d4_first.next_rtp.wrapping_sub(u_d4_first.playhead_rtp),
                    lead
                );

                let d7_first = pack_ptp_time_announce(playhead_rtp, ptp_ns, next_rtp, tl_id, true);
                assert_eq!(d7_first.len(), 28);
                assert_eq!(&d7_first[0..4], &[0x90, 0xD7, 0x00, 0x07]);
                assert_eq!(&d7_first[4..8], &playhead_rtp.to_be_bytes());
                assert_eq!(&d7_first[8..16], &ptp_ns.to_be_bytes());
                assert_eq!(&d7_first[16..20], &next_rtp.to_be_bytes());
                assert_eq!(&d7_first[20..28], &tl_id.to_be_bytes());
                let u_d7_first = unpack_ptp_time_announce(&d7_first).expect("unpack 0x90 0xD7");
                assert!(u_d7_first.is_first);
                assert_eq!(u_d7_first.sequence, PTP_SYNC_FIRST_SEQ_WORD);
                assert_eq!(u_d7_first.playhead_rtp, playhead_rtp);
                assert_eq!(u_d7_first.next_rtp, next_rtp);
                assert_eq!(
                    u_d7_first.next_rtp.wrapping_sub(u_d7_first.playhead_rtp),
                    lead
                );

                // Periodic (`is_first == false`): `[0x80, PT, 0x00, 0x04, playhead_rtp, ts, next_rtp, ...]`
                let d4_per = pack_ntp_time_announce(playhead_rtp, ntp_ts, next_rtp, false);
                assert_eq!(&d4_per[0..4], &[0x80, 0xD4, 0x00, 0x04]);
                assert_eq!(&d4_per[4..8], &playhead_rtp.to_be_bytes());
                assert_eq!(&d4_per[16..20], &next_rtp.to_be_bytes());
                let rx_next = u32::from_be_bytes([d4_per[16], d4_per[17], d4_per[18], d4_per[19]]);
                let rx_play = u32::from_be_bytes([d4_per[4], d4_per[5], d4_per[6], d4_per[7]]);
                assert_eq!(rx_next.wrapping_sub(rx_play), lead);

                let d7_per = pack_ptp_time_announce(playhead_rtp, ptp_ns, next_rtp, tl_id, false);
                assert_eq!(&d7_per[0..4], &[0x80, 0xD7, 0x00, 0x04]);
                assert_eq!(&d7_per[4..8], &playhead_rtp.to_be_bytes());
                assert_eq!(&d7_per[16..20], &next_rtp.to_be_bytes());
                let u_d7_per = unpack_ptp_time_announce(&d7_per).expect("unpack 0x80 0xD7");
                assert!(!u_d7_per.is_first);
                assert_eq!(u_d7_per.sequence, PTP_SYNC_SEQ_WORD);
                assert_eq!(u_d7_per.next_rtp.wrapping_sub(u_d7_per.playhead_rtp), lead);
            }
        }
    }

    #[test]
    fn test_multi_hour_ntp_session_134ppm_skew_0xd2_0xd3_monotonicity_and_0xd4_cushion() {
        // 5.0-hour (18,000 s > 4.5 h = 16,200 s) deterministic `"NTP"` simulation at BOTH 44.1 kHz
        // and 48 kHz reproducing the exact `+134 ppm` `Linux host -> Living Room` crystal skew (`100 ms /
        // 134 ppm = 746.27 s = 12m 26s` = 24.1 former crackle cycles!) across `u32::MAX` wraparound.
        for (sr, expected_lead) in [
            (44_100u32, LOW_LATENCY_PLAYOUT_LEAD_SAMPLES),
            (48_000u32, LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K),
        ] {
            let clock = Arc::new(TimingClock::new(0, 0));
            clock.set_sender_master(true);
            let mut sync = ClockSyncMachine::with_sample_rate(Arc::clone(&clock), false, 0, sr);
            assert_eq!(sync.mode(), TimingMode::Ntp);

            let t0_ns: u64 = 1_000_000_000;
            // Start 40,000,000 samples below u32::MAX so u32 wraparound happens ~14-15 minutes in!
            let rtp_start: u32 = u32::MAX - 40_000_000;
            sync.start(t0_ns, rtp_start);
            let init_raw = sync.poll_datagram().expect("initial 0x90 0xD4");
            assert_eq!(&init_raw[0..4], &[0x90, NTP_PAYLOAD_TYPE, 0x00, 0x07]);
            let init_d4 = unpack_ntp_time_announce(&init_raw).expect("unpack init 0xD4");
            assert_eq!(init_d4.sequence, PTP_SYNC_FIRST_SEQ_WORD);
            assert_eq!(init_d4.next_rtp, rtp_start);
            assert_eq!(
                init_d4.next_rtp.wrapping_sub(init_d4.playhead_rtp),
                expected_lead
            );

            // Receiver crystal runs +134 ppm fast (`1_000_134_000` rx ns per `1_000_000_000` sender ns),
            // disciplining its sender-offset estimate from 3-second `0xD2 -> 0xD3` NTP exchanges and
            // ASRC playout target from 1-second `0xD4` `(playhead_rtp, ntp_compact, next_rtp)`.
            let rx_clock_ns = |sender_mono_ns: u64| -> u64 {
                50_000_000_000u64
                    + (((sender_mono_ns as u128) * 1_000_134_000) / 1_000_000_000) as u64
            };
            let mut prev_ntp_compact = init_d4.ntp_compact;
            let mut prev_playhead = init_d4.playhead_rtp;
            let mut prev_d3_tx: u64 = 0;
            let mut saw_wrap = false;
            let mut estimated_sender_minus_rx_ns: i128 = 0;

            for sec in 1..=18_000u64 {
                let now_ns = t0_ns + sec * 1_000_000_000;

                // Every 3 seconds, receiver sends a 32-byte `0xD2` NTP timing probe (`1.5 ms` each way)
                if sec == 1 || sec.is_multiple_of(3) {
                    let t1_rx_ns = rx_clock_ns(now_ns - 1_500_000);
                    let t4_rx_ns = rx_clock_ns(now_ns + 1_500_000);
                    let t1_compact =
                        (NTP_EPOCH_OFFSET_SECS << 32) + compact_timestamp_from_ns(t1_rx_ns);
                    let mut req = [0u8; 32];
                    req[0] = 0x80;
                    req[1] = 0xD2;
                    req[2..4].copy_from_slice(&(sec as u16).to_be_bytes());
                    req[24..32].copy_from_slice(&t1_compact.to_be_bytes());

                    let rx_ntp = clock.now_ntp_compact_at(now_ns);
                    let tx_ntp = clock.now_ntp_compact_at(now_ns);
                    let resp = pack_ntp_timing_response(&req, rx_ntp, tx_ntp).expect("0xD3");
                    let t2 = u64::from_be_bytes(resp[16..24].try_into().expect("8B"));
                    let t3 = u64::from_be_bytes(resp[24..32].try_into().expect("8B"));
                    assert!(
                        t3 > t2,
                        "0xD3 must enforce T3 > T2 at sec={sec}: t2={t2}, t3={t3}"
                    );
                    assert!(t2 > prev_d3_tx);
                    prev_d3_tx = t3;

                    let t2_sender_ns =
                        ptp_nanoseconds_from_compact(t2 - (NTP_EPOCH_OFFSET_SECS << 32)) as i128;
                    let t3_sender_ns =
                        ptp_nanoseconds_from_compact(t3 - (NTP_EPOCH_OFFSET_SECS << 32)) as i128;
                    // Standard RFC 5905 clock offset: ((T2 - T1) + (T3 - T4)) / 2
                    estimated_sender_minus_rx_ns =
                        ((t2_sender_ns - t1_rx_ns as i128) + (t3_sender_ns - t4_rx_ns as i128)) / 2;
                }

                let raw_rtp = rtp_start.wrapping_add(((sec * u64::from(sr)) & 0xFFFF_FFFF) as u32);
                assert!(!sync.handle_timeout(now_ns, raw_rtp));
                let raw_d4 = sync.poll_datagram().expect("periodic 0x80 0xD4");
                assert_eq!(&raw_d4[0..4], &[0x80, NTP_PAYLOAD_TYPE, 0x00, 0x04]);
                let d4 = unpack_ntp_time_announce(&raw_d4).expect("unpack periodic 0xD4");
                assert!(!d4.is_first);
                assert_eq!(d4.sequence, PTP_SYNC_SEQ_WORD);
                assert!(d4.ntp_compact > prev_ntp_compact);
                assert_eq!(
                    d4.next_rtp.wrapping_sub(d4.playhead_rtp),
                    expected_lead,
                    "0xD4 must advertise exact {expected_lead}-sample cushion at sec={sec} (sr={sr})"
                );

                if d4.playhead_rtp < prev_playhead {
                    saw_wrap = true;
                }
                let step_samples = d4.playhead_rtp.wrapping_sub(prev_playhead) as i32;
                assert!(
                    (step_samples - sr as i32).abs() <= 2,
                    "unexpected playhead step at sec={sec} (sr={sr}): {step_samples}"
                );

                // Verify receiver's perceived DAC cushion for `raw_rtp` stays locked at 100 ms +/- 1 ms
                // across all 5 hours (never draining at 12m 26s = 746 s!).
                let announce_sender_ns =
                    ptp_nanoseconds_from_compact(d4.ntp_compact - (NTP_EPOCH_OFFSET_SECS << 32))
                        as i128;
                let samples_ahead = (raw_rtp.wrapping_sub(d4.playhead_rtp) as i32) as i128;
                let target_sender_ns =
                    announce_sender_ns + (samples_ahead * 1_000_000_000) / i128::from(sr);
                let now_sender_est_ns = rx_clock_ns(now_ns) as i128 + estimated_sender_minus_rx_ns;
                let cushion_ns = target_sender_ns - now_sender_est_ns;
                assert!(
                    (99_000_000..=101_000_000).contains(&cushion_ns),
                    "NTP ASRC cushion drifted at sec={sec} (sr={sr}): {:.3} ms",
                    cushion_ns as f64 / 1e6
                );

                prev_ntp_compact = d4.ntp_compact;
                prev_playhead = d4.playhead_rtp;
            }

            assert!(
                saw_wrap,
                "must exercise u32::MAX RTP wraparound for sr={sr}"
            );
        }
    }

    #[test]
    fn test_pack_ntp_timing_request_and_responder_hole_punch_loopback() {
        let tx_ts: u64 = 0xE9A1_B2C3_D4E5_F607;
        let req = pack_ntp_timing_request(tx_ts);
        assert_eq!(req.len(), NTP_TIMING_PACKET_LEN);
        assert_eq!(&req[0..4], &[0x80, NTP_TIMING_REQ_PAYLOAD_TYPE, 0x00, 0x07]);
        assert!(req[4..24].iter().all(|&b| b == 0));
        assert_eq!(&req[24..32], &tx_ts.to_be_bytes());

        // Verify sync NtpTimingResponder::send_hole_punch transmits a valid 32-byte 0xD2
        // from its bound local_port to the receiver's timingPort, and safely ignores a 0xD3 reply
        // without incrementing responses_sent while still answering inbound 0xD2 probes.
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut responder =
            NtpTimingResponder::bind_and_start(false, Arc::clone(&clock)).expect("bind responder");
        let peer_sock = UdpSocket::bind("127.0.0.1:0").expect("bind peer timingPort");
        peer_sock
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("set read timeout");
        let peer_addr = peer_sock.local_addr().expect("peer addr");

        responder
            .send_hole_punch(peer_addr)
            .expect("send outbound 0xD2 hole-punch");

        let mut buf = [0u8; 64];
        let (n, src) = peer_sock.recv_from(&mut buf).expect("recv 0xD2 hole-punch");
        assert_eq!(n, NTP_TIMING_PACKET_LEN);
        assert_eq!(
            src.port(),
            responder.local_port(),
            "hole-punch must originate from responder's bound local timingPort"
        );
        assert_eq!(&buf[0..4], &[0x80, NTP_TIMING_REQ_PAYLOAD_TYPE, 0x00, 0x07]);
        assert!(buf[4..24].iter().all(|&b| b == 0));
        let punch_tx = u64::from_be_bytes(buf[24..32].try_into().expect("8B tx"));
        assert!(punch_tx >> 32 >= NTP_EPOCH_OFFSET_SECS + SENDER_BOOT_OFFSET_SECS);

        // If peer replies with 0xD3 to the hole-punch, responder must ignore it without incrementing responses_sent
        let d3_reply = pack_ntp_timing_response(&buf[..n], punch_tx + 10, punch_tx + 11)
            .expect("pack 0xD3 reply");
        peer_sock
            .send_to(&d3_reply, src)
            .expect("send 0xD3 reply back to responder");
        thread::sleep(Duration::from_millis(30));
        assert_eq!(
            responder.responses_sent(),
            0,
            "inbound 0xD3 must not increment responses_sent"
        );

        // Subsequent inbound 0xD2 from peer is answered with 0xD3 and increments responses_sent to 1
        let peer_probe = pack_ntp_timing_request(0x83AA_7E80_1122_3344);
        peer_sock
            .send_to(&peer_probe, src)
            .expect("send peer 0xD2 probe");
        let (rn, rsrc) = peer_sock.recv_from(&mut buf).expect("recv 0xD3 response");
        assert_eq!(rn, NTP_TIMING_PACKET_LEN);
        assert_eq!(rsrc.port(), responder.local_port());
        assert_eq!(buf[1], NTP_TIMING_RESP_PAYLOAD_TYPE);
        assert_eq!(&buf[8..16], &0x83AA_7E80_1122_3344u64.to_be_bytes());
        assert_eq!(responder.responses_sent(), 1);

        responder.stop();
        assert!(responder.send_hole_punch(peer_addr).is_err());
    }

    #[test]
    fn test_ntp_responder_and_ptp_announcer_drop_spoofed_ip_and_rate_limit() {
        let valid_req = pack_ntp_timing_request(0x83AA_7E80_0000_1234);
        let mut oversized = valid_req.to_vec();
        oversized.push(0xFF);
        assert!(
            pack_ntp_timing_response(&oversized, 10, 11).is_none(),
            "pack_ntp_timing_response must reject >32-byte packets"
        );
        let mut bad_ver = valid_req;
        bad_ver[0] = 0x40;
        assert!(
            pack_ntp_timing_response(&bad_ver, 10, 11).is_none(),
            "pack_ntp_timing_response must reject non-RTP-v2 version bits"
        );

        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);

        let auth_sock = UdpSocket::bind("127.0.0.2:0").expect("bind 127.0.0.2");
        let auth_addr = auth_sock.local_addr().expect("auth addr");
        auth_sock
            .set_read_timeout(Some(Duration::from_millis(80)))
            .expect("timeout");

        let spoof_sock = UdpSocket::bind("127.0.0.1:0").expect("bind 127.0.0.1");
        spoof_sock
            .set_read_timeout(Some(Duration::from_millis(80)))
            .expect("timeout");

        let mut responder =
            NtpTimingResponder::bind_and_start_for_peer(auth_addr.ip(), Arc::clone(&clock))
                .expect("start peer-restricted responder");
        let resp_addr = SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            responder.local_port(),
        );

        // Spoofed 127.0.0.1 probe must be dropped
        spoof_sock
            .send_to(&valid_req, resp_addr)
            .expect("send spoofed 0xD2");
        let mut rx = [0u8; 64];
        assert!(
            spoof_sock.recv_from(&mut rx).is_err(),
            "NtpTimingResponder must drop 0xD2 from spoofed IP"
        );
        assert_eq!(responder.responses_sent(), 0);

        // Flood from authorized 127.0.0.2 must be rate-limited at <= MAX_NTP_RESPONSES_PER_SEC
        for _ in 0..60 {
            let _ = auth_sock.send_to(&valid_req, resp_addr);
        }
        let mut got = 0usize;
        while auth_sock.recv_from(&mut rx).is_ok() {
            got += 1;
        }
        assert!(got >= 1 && got <= MAX_NTP_RESPONSES_PER_SEC as usize);
        assert!(responder.responses_sent() <= u64::from(MAX_NTP_RESPONSES_PER_SEC));
        responder.stop();

        // PtpTimeAnnouncer must drop spoofed-IP 0xD2 and 0xD5 NACKs
        let local_ctrl = UdpSocket::bind("0.0.0.0:0").expect("bind ctrl");
        let ctrl_addr = SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            local_ctrl.local_addr().expect("ctrl local").port(),
        );
        let framer = Arc::new(Mutex::new(AudioFramer::new(&[0x42u8; 32], false)));
        framer
            .lock()
            .expect("framer lock")
            .frame_alac_payload(&[0x11u8; 64])
            .expect("populate seq 1");
        let mut announcer = PtpTimeAnnouncer::start_with_mode_and_rate(
            local_ctrl,
            auth_addr,
            Arc::clone(&clock),
            Duration::from_secs(5),
            None,
            Some(Arc::clone(&framer)),
            false,
            ALAC_SAMPLE_RATE,
        )
        .expect("start announcer");

        // Spoofed 0xD2 and spoofed 0xD5 from 127.0.0.1 must both be dropped
        spoof_sock
            .send_to(&valid_req, ctrl_addr)
            .expect("send spoofed 0xD2 to announcer");
        let nack_d5 = [0x80u8, 0xD5, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00];
        spoof_sock
            .send_to(&nack_d5, ctrl_addr)
            .expect("send spoofed 0xD5 to announcer");
        assert!(spoof_sock.recv_from(&mut rx).is_err());
        assert_eq!(
            framer.lock().expect("framer lock").stats().nacks_received,
            0,
            "spoofed-IP NACK must never reach AudioFramer"
        );
        announcer.stop();
    }

    #[test]
    fn test_compute_playout_lead_samples_and_clock_sync_dynamic_lead() {
        // Mirror Display (VideoAndAudio): keeps exact 100.0 ms lip-sync lead on Apple TV's 27 ms
        // screen-mirroring pipeline and when arrivalToRenderLatencyMs is absent.
        assert_eq!(
            compute_playout_lead_samples(44_100, false, None),
            LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
        );
        assert_eq!(
            compute_playout_lead_samples(48_000, false, None),
            LOW_LATENCY_PLAYOUT_LEAD_SAMPLES_48K
        );
        assert_eq!(
            compute_playout_lead_samples(44_100, false, Some(27)),
            LOW_LATENCY_PLAYOUT_LEAD_SAMPLES
        );
        // Slow AVR in Mirror Display (120 ms render): lifts to 120 + 70 = 190 ms so packets stay on time.
        assert_eq!(
            compute_playout_lead_samples(44_100, false, Some(120)),
            (44_100u64 * 190 / 1000) as u32
        );

        // Audio-Only (usingScreen = false):
        // - Apple TV reports arrivalToRenderLatencyMs = 108 ms -> 108 + 200 = 308 ms (13,582 samples @ 44.1 kHz),
        //   preventing every packet from dropping as late behind the 108 ms HDMI render pipeline!
        let atv_ao_lead = compute_playout_lead_samples(44_100, true, Some(108));
        assert_eq!(atv_ao_lead, (44_100u64 * 308 / 1000) as u32);
        assert_eq!(atv_ao_lead, 13_582);

        // - HomePod (70 ms) or omitted -> 300 ms floor (13,230 @ 44.1 kHz, 14,400 @ 48 kHz).
        assert_eq!(
            compute_playout_lead_samples(44_100, true, Some(70)),
            (44_100u64 * 300 / 1000) as u32
        );
        assert_eq!(
            compute_playout_lead_samples(48_000, true, None),
            (48_000u64 * 300 / 1000) as u32
        );

        // - Pathological huge render latency is clamped to MAX_DYNAMIC_PLAYOUT_LEAD_MS (750 ms < 850 ms latencyMax).
        assert_eq!(
            compute_playout_lead_samples(44_100, true, Some(1_500)),
            (44_100u64 * u64::from(MAX_DYNAMIC_PLAYOUT_LEAD_MS) / 1000) as u32
        );

        // ClockSyncMachine emits exact `next_rtp - playhead_rtp == lead_samples` on initial 0x90,
        // reset_anchor 0x90, and periodic 0x80 0xD4 TimeAnnounce datagrams.
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut sync =
            ClockSyncMachine::with_sample_rate_and_lead(clock, false, 0, 44_100, atv_ao_lead);
        assert_eq!(sync.playout_lead_samples(), atv_ao_lead);

        sync.start(1_000_000_000, 44_100);
        let pkt0 = unpack_ntp_time_announce(&sync.poll_datagram().expect("init 0xD4"))
            .expect("unpack init 0xD4");
        assert!(pkt0.is_first);
        assert_eq!(pkt0.next_rtp.wrapping_sub(pkt0.playhead_rtp), atv_ao_lead);

        sync.reset_anchor(1_250_000_000, 55_125);
        let pkt1 = unpack_ntp_time_announce(&sync.poll_datagram().expect("reanchor 0xD4"))
            .expect("unpack reanchor 0xD4");
        assert!(pkt1.is_first);
        assert_eq!(pkt1.next_rtp.wrapping_sub(pkt1.playhead_rtp), atv_ao_lead);

        sync.handle_timeout(2_250_000_000, 99_225);
        let pkt2 = unpack_ntp_time_announce(&sync.poll_datagram().expect("periodic 0xD4"))
            .expect("unpack periodic 0xD4");
        assert!(!pkt2.is_first);
        assert_eq!(pkt2.next_rtp.wrapping_sub(pkt2.playhead_rtp), atv_ao_lead);
    }
}
