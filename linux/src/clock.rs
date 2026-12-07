// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared Linux `CLOCK_MONOTONIC` nanosecond timebase for PipeWire video, PipeWire audio,
//! and protocol timing synchronization.
//!
//! [`MonotonicClockBase`] anchors all streams to a single monotonic epoch while keeping
//! independent watermarks for audio elapsed time and compositor `SPA_META_Header::pts` video
//! scanout timestamps so neither stream can stall or jitter the other.

use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum age (`250 ms`) of a compositor `SPA_META_Header::pts` relative to current
/// `CLOCK_MONOTONIC` before treating it as invalid / 0-based relative stream time.
const PW_PTS_MAX_PAST_NS: u64 = 250_000_000;

/// Maximum future lead (`50 ms`) of a compositor scanout `SPA_META_Header::pts` relative to
/// current `CLOCK_MONOTONIC` before treating it as out-of-domain.
const PW_PTS_MAX_FUTURE_NS: u64 = 50_000_000;

/// Shared `CLOCK_MONOTONIC` nanosecond epoch used across PipeWire video capture,
/// PipeWire audio capture, and `TokioAirPlay2Client` / `TimingClock` so all A/V
/// timestamps originate from the exact same monotonic clock base without cross-clamping
/// independent audio and video stream timelines.
#[derive(Debug)]
pub struct MonotonicClockBase {
    epoch_ns: u64,
    last_elapsed_ns: AtomicU64,
    last_pw_pts_ns: AtomicU64,
}

impl MonotonicClockBase {
    /// Captures the current `CLOCK_MONOTONIC` timestamp as timestamp `0`.
    pub fn now() -> Self {
        Self {
            epoch_ns: raw_clock_monotonic_ns(),
            last_elapsed_ns: AtomicU64::new(0),
            last_pw_pts_ns: AtomicU64::new(0),
        }
    }

    /// Creates a clock base anchored at an explicit `CLOCK_MONOTONIC` nanosecond value (for tests).
    pub fn from_epoch_ns(epoch_ns: u64) -> Self {
        Self {
            epoch_ns,
            last_elapsed_ns: AtomicU64::new(0),
            last_pw_pts_ns: AtomicU64::new(0),
        }
    }

    /// Returns the raw `CLOCK_MONOTONIC` epoch in nanoseconds.
    #[inline]
    pub fn epoch_ns(&self) -> u64 {
        self.epoch_ns
    }

    /// Returns monotonically non-decreasing nanoseconds elapsed since this base was created.
    ///
    /// Uses an independent atomic watermark from [`Self::stamp_video_pts`] / [`Self::stamp_pw_pts`]
    /// so high-frequency 44.1 kHz audio callbacks never clobber compositor vsync video PTS (and
    /// future scanout video PTS never freezes `elapsed_ns`).
    #[inline]
    pub fn elapsed_ns(&self) -> u64 {
        self.normalize_monotonic_ns(raw_clock_monotonic_ns())
    }

    /// Converts an external `CLOCK_MONOTONIC` timestamp into nanoseconds relative to this shared
    /// epoch, clamping against the general `elapsed_ns` watermark.
    #[inline]
    pub fn normalize_monotonic_ns(&self, raw_monotonic_ns: u64) -> u64 {
        let rel = raw_monotonic_ns.saturating_sub(self.epoch_ns);
        let prev = self.last_elapsed_ns.load(Ordering::Relaxed);
        let mono = rel.max(prev);
        let _ = self.last_elapsed_ns.fetch_max(mono, Ordering::AcqRel);
        mono
    }

    /// Validates an optional PipeWire `SPA_META_Header::pts` against `now_raw_ns`
    /// (`[now_raw_ns - 250 ms, now_raw_ns + 50 ms]`, reliably rejecting 0-based relative `pts`
    /// even when system uptime since boot is `< 60 s`) and enforces per-stream monotonicity via
    /// `last_stream_pts_ns` without touching `elapsed_ns()`.
    #[inline]
    pub fn map_pw_pts_at(
        &self,
        spa_meta_pts: Option<i64>,
        now_raw_ns: u64,
        last_stream_pts_ns: &mut u64,
    ) -> u64 {
        let chosen_raw = Self::select_valid_monotonic_pts(spa_meta_pts, now_raw_ns);
        let rel = chosen_raw.saturating_sub(self.epoch_ns);
        let mono = rel.max(*last_stream_pts_ns);
        *last_stream_pts_ns = mono;
        mono
    }

    /// Per-stream PipeWire video PTS mapper anchored to `epoch_ns` with caller-owned stream
    /// monotonicity (`last_stream_pts_ns`), completely isolated from `pw_audio`'s `elapsed_ns()`.
    #[inline]
    pub fn stamp_video_pts(&self, spa_meta_pts: Option<i64>, last_stream_pts_ns: &mut u64) -> u64 {
        self.map_pw_pts_at(spa_meta_pts, raw_clock_monotonic_ns(), last_stream_pts_ns)
    }

    /// Converts an optional PipeWire `SPA_META_Header::pts` (`i64`, `CLOCK_MONOTONIC` ns when `> 0`)
    /// into our shared relative timeline, falling back to `clock_gettime(CLOCK_MONOTONIC)`.
    #[inline]
    pub fn stamp_pw_pts(&self, spa_meta_pts: Option<i64>) -> u64 {
        let now_raw = raw_clock_monotonic_ns();
        let chosen_raw = Self::select_valid_monotonic_pts(spa_meta_pts, now_raw);
        let rel = chosen_raw.saturating_sub(self.epoch_ns);
        let prev = self.last_pw_pts_ns.load(Ordering::Relaxed);
        let mono = rel.max(prev);
        let _ = self.last_pw_pts_ns.fetch_max(mono, Ordering::AcqRel);
        mono
    }

    #[inline]
    fn select_valid_monotonic_pts(spa_meta_pts: Option<i64>, now_raw_ns: u64) -> u64 {
        match spa_meta_pts {
            Some(pts) if pts > 0 => {
                let raw = pts as u64;
                let min_valid = now_raw_ns.saturating_sub(PW_PTS_MAX_PAST_NS);
                let max_valid = now_raw_ns.saturating_add(PW_PTS_MAX_FUTURE_NS);
                if raw >= min_valid && raw <= max_valid {
                    raw
                } else {
                    now_raw_ns
                }
            }
            _ => now_raw_ns,
        }
    }
}

/// Reads Linux `CLOCK_MONOTONIC` in nanoseconds via `libc::clock_gettime`.
#[inline]
pub fn raw_clock_monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, stack-allocated `libc::timespec` out-pointer and
    // `libc::CLOCK_MONOTONIC` is a standard Linux POSIX monotonic clock ID.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monotonic_clock_base_normalizes_and_never_regresses() {
        let base = MonotonicClockBase::from_epoch_ns(1_000_000_000_000);
        assert_eq!(base.normalize_monotonic_ns(1_000_016_666_667), 16_666_667);
        // Out-of-order older timestamp clamps to last_elapsed_ns rather than regressing
        assert_eq!(base.normalize_monotonic_ns(1_000_010_000_000), 16_666_667);
        assert_eq!(base.normalize_monotonic_ns(1_000_033_333_334), 33_333_334);
    }

    #[test]
    fn test_stamp_pw_pts_accepts_clock_monotonic_and_falls_back_on_small_relative() {
        let now = raw_clock_monotonic_ns();
        let base = MonotonicClockBase::from_epoch_ns(now);
        let future_pts = (now + 5_000_000) as i64;
        assert_eq!(base.stamp_pw_pts(Some(future_pts)), 5_000_000);
        assert!(base.stamp_pw_pts(None) >= 5_000_000);
    }

    #[test]
    fn test_video_pts_and_audio_elapsed_never_clobber_each_other() {
        let epoch = 500_000_000_000u64;
        let base = MonotonicClockBase::from_epoch_ns(epoch);
        let mut last_video_pts = 0u64;

        // Simulate 60 Hz Mutter rendering at exact 16.666667 ms intervals while PipeWire IPC
        // delivers the DMA-BUF 3.2 ms later AND `pw_audio` ran 1 ms earlier (`+2.2 ms` ahead of
        // Mutter's vsync!). Video `pts_ns` must preserve Mutter's exact 16.67 ms cadence without
        // 1-5 ms audio beat-frequency jitter!
        for frame_idx in 1..=4u64 {
            let mutter_vsync_raw = epoch + frame_idx * 16_666_667;
            let audio_wakeup_raw = mutter_vsync_raw + 2_200_000;
            let video_dequeue_raw = mutter_vsync_raw + 3_200_000;

            let audio_ts = base.normalize_monotonic_ns(audio_wakeup_raw);
            assert_eq!(audio_ts, frame_idx * 16_666_667 + 2_200_000);

            let video_pts = base.map_pw_pts_at(
                Some(mutter_vsync_raw as i64),
                video_dequeue_raw,
                &mut last_video_pts,
            );
            assert_eq!(
                video_pts,
                frame_idx * 16_666_667,
                "pw_audio wakeup must never overwrite Mutter's exact vsync pts_ns"
            );
        }

        // Conversely, a future scanout `meta_pts` (+8 ms ahead of `now_raw`) must NOT advance
        // `last_elapsed_ns` or freeze `pw_audio` timestamps!
        let now_raw = epoch + 100_000_000;
        let future_scanout_pts = (now_raw + 8_000_000) as i64;
        let v_scanout = base.map_pw_pts_at(Some(future_scanout_pts), now_raw, &mut last_video_pts);
        assert_eq!(v_scanout, 108_000_000);
        let audio_at_101ms = base.normalize_monotonic_ns(epoch + 101_000_000);
        assert_eq!(
            audio_at_101ms, 101_000_000,
            "future video scanout pts must not freeze audio elapsed_ns at 108 ms"
        );
    }

    #[test]
    fn test_map_pw_pts_at_rejects_zero_based_relative_pts_even_at_low_uptime() {
        // Host booted only 5.0 seconds ago (< old 60 s heuristic!)
        let epoch = 4_800_000_000u64;
        let now_raw = 5_000_000_000u64;
        let base = MonotonicClockBase::from_epoch_ns(epoch);
        let mut last_video_pts = 0u64;

        // Compositor emits 0-based stream-relative pts = 16.67 ms (far outside [now - 250ms, now + 50ms])
        let pts = base.map_pw_pts_at(Some(16_666_667), now_raw, &mut last_video_pts);
        assert_eq!(
            pts, 200_000_000,
            "0-based relative pts must be rejected even when host uptime < 60 s"
        );
    }
}
