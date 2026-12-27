// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! ThrowBeam Linux platform layer: Wayland `xdg-desktop-portal` ScreenCast capture, PipeWire
//! zero-copy `DMA-BUF` video and per-application audio isolation, patent-clean H.264 encoding,
//! Avahi D-Bus discovery, and privacy-redacted host diagnostics.
//!
//! # Architecture Overview
//!
//! `throwbeam-linux` bridges Linux desktop multimedia subsystems into the sans-I/O protocol
//! engine provided by `throwbeam-core` (`throwbeam_core`):
//!
//! - [`autostart`]: Cross-packaging Linux login autostart (`~/.config/autostart` desktop entry
//!   on native packages, `org.freedesktop.portal.Background` inside Flatpak sandboxes).
//! - [`portal`]: Wayland `xdg-desktop-portal` `ScreenCast` sessions (`ashpd`) with `0600`
//!   per-mode `restore_token` persistence and compositor disconnect detection.
//! - [`pw_video`]: Real-time PipeWire video capture supporting GNOME Mutter two-pod `DMA-BUF`
//!   modifier fixation, `F_DUPFD_CLOEXEC` descriptor duplication, and asynchronous VPP blit
//!   completion return so `.process()` never blocks on encoding.
//! - [`pw_audio`]: PipeWire per-application audio isolation and ephemeral virtual sink capture
//!   producing `44.1 kHz` / `48 kHz` stereo frames aligned to AirPlay 2 ALAC/PCM quanta.
//! - [`encoder`]: H.264 encoding via runtime-loaded `libva-drm.so.2` VA-API
//!   (`VAEntrypointEncSliceLP`/`VAEntrypointEncSlice` + GPU VPP letterboxing), BSD-licensed
//!   Cisco `libopenh264.so.8` software fallback, and optional runtime-loaded `libx264`
//!   (`x264-dlopen` feature), normalized to 4-byte AVCC access units.
//! - [`pipeline`]: End-to-end [`LinuxCastPipeline`] tying capture, encoding, static-screen
//!   keepalives, hot-swapping, and [`EngineTelemetry`] together over `TokioAirPlay2Client`.
//! - [`clock`]: Shared `CLOCK_MONOTONIC` nanosecond epoch ([`MonotonicClockBase`]) isolating
//!   video vsync PTS and audio elapsed timelines without cross-clamping.
//! - [`avahi`]: Fast-path `org.freedesktop.Avahi` D-Bus mDNS receiver discovery.
//! - [`doctor`]: Privacy-redacted [`DoctorReport`] diagnostics and deterministic PII scrubbing.
//! - [`hardening`]: Process dumpability/core-dump suppression and trusted system binary lookup.
//! - [`settings`]: Atomic `0600` persistent user preferences (`settings.json`).
//! - [`session_guard`]: `org.freedesktop.portal.Inhibit` sleep inhibition and lock-screen privacy monitor.
//! - [`mpris`]: MPRIS2 "Now Playing" watcher and zero-SSRF local cover-art PNG sanitizer.
//!
//! # Safety Policy
//!
//! All FFI calls (`libc`, PipeWire raw buffers, runtime-loaded `libva`/`libva-drm`,
//! `libopenh264`, and optional `libx264`) are explicitly isolated and audited with `// SAFETY:`
//! invariants under `#![deny(unsafe_op_in_unsafe_fn)]`,
//! `#![deny(clippy::undocumented_unsafe_blocks)]`, and `#![deny(clippy::missing_safety_doc)]`.

#![deny(clippy::unwrap_used)]
#![cfg_attr(not(test), deny(clippy::expect_used))]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![deny(clippy::missing_safety_doc)]

pub mod autostart;
pub mod avahi;
pub mod clock;
pub mod doctor;
pub mod encoder;
pub mod hardening;
pub mod mpris;
pub mod pipeline;
pub mod portal;
pub mod pw_audio;
pub mod pw_video;
pub mod session_guard;
pub mod settings;

use std::path::Path;

use serde::{Deserialize, Serialize};
#[cfg(test)]
use throwbeam_core::{
    AudioFormat, AudioFrame, AudioIsolationTarget, AudioSource, CaptureTargetMode, CoreError,
    FrameSource, PixelFormat, VideoFrame, ZeroCopyBufferHandle,
};

pub use autostart::{
    autostart_desktop_path, flatpak_autostart_state_path, is_flatpak_sandbox,
    is_flatpak_sandbox_at, read_autostart_state, set_autostart_enabled, AutostartBackend,
    AutostartState, AUTOSTART_DESKTOP_FILENAME,
};
pub use avahi::discover_avahi_receivers;
pub use clock::{raw_clock_monotonic_ns, MonotonicClockBase};
pub use doctor::{
    classify_timing_diagnostics, collect_doctor_report, evaluate_adaptive_bitrate_readiness,
    evaluate_audio_only_readiness, evaluate_speaker_discovery_readiness, is_avahi_dbus_available,
    is_status_notifier_watcher_available, parse_pactl_monitor_sources_count,
    probe_audio_only_diagnostics, probe_mdns_udp_5353_bindable, probe_security_posture,
    probe_security_posture_at, probe_timing_diagnostics, scrub_sensitive_text,
    scrub_sensitive_text_with_context, AdaptiveBitrateDiagnostics, AudioOnlyDiagnostics,
    DoctorReport, EncoderAbrReadiness, EnvHealthDiagnostics, PipeWireDiagnostics,
    SecurityPostureDiagnostics, SpeakerDiscoveryDiagnostics, StatePresenceDiagnostics,
    TimingDiagnostics, UdpPortProbeStatus, WifiDiagnostics, MDNS_UDP_PORT, PTP_EVENT_UDP_PORT,
    PTP_GENERAL_UDP_PORT,
};
pub use encoder::nvenc::{probe_nvenc_availability, NvencEncoder, NvencProbeInfo};
pub use encoder::openh264::{probe_openh264_diagnostics, OpenH264Diagnostics};
pub use encoder::vaapi::{probe_vaapi_diagnostics, VaApiDiagnostics};
pub use encoder::{
    compute_letterbox_rect, create_h264_encoder, normalize_annex_b_to_avcc, probe_x264_diagnostics,
    CapturedVideoFrame, DmaBufPlane, EncodedAccessUnit, EncoderConfig, EncoderPreference,
    H264VideoEncoder, LetterboxRect, NormalizedAvccAu, VideoInputBuffer, X264Diagnostics,
};
pub use hardening::{
    harden_process_runtime, is_coredump_override_set, probe_process_hardening_status,
    resolve_trusted_system_binary, ProcessHardeningReport, THROWBEAM_ALLOW_COREDUMP_ENV,
};
pub use mpris::{
    parse_safe_local_art_url, probe_mpris_diagnostics, sanitize_artwork_bytes,
    sanitize_artwork_from_art_url, sanitize_artwork_from_local_path, sanitize_mpris_text,
    MprisDiagnostics, MprisWatcher, NowPlayingUpdate, MAX_ARTWORK_DECODE_DIM,
    MAX_ARTWORK_DECODE_PIXELS, MAX_ARTWORK_ENCODED_PNG_BYTES, MAX_ARTWORK_OUTPUT_DIM,
    MAX_ARTWORK_RAW_BYTES, MAX_MPRIS_TEXT_CHARS, MPRIS_BUS_PREFIX, MPRIS_DEBOUNCE_WINDOW,
};
pub use pipeline::{
    resolve_encoder_config, resolve_standalone_audio_config, EngineTelemetry,
    EngineTelemetrySnapshot, LinuxCastPipeline, LinuxCastPipelineConfig, LinuxCastPipelineOptions,
    VIDEO_RING_SLOT_CAPACITY_BYTES,
};
pub use portal::{
    default_restore_token_path, open_screencast_session, PortalRestoreTokenStore,
    PortalStreamHandle, MAX_RESTORE_TOKEN_BYTES,
};
pub use pw_audio::{
    capture_node_latency_for_rate, convert_f32le_to_s16le_into, deduplicate_audio_targets,
    exact_samples_duration_ns, linear_f32_to_s16, list_audio_targets, normalize_audio_sample_rate,
    parse_pipewire_default_sink_name, resolve_isolation_target_serial, soft_clip_f32_to_s16,
    AppAudioMatcher, AudioCaptureSource, AudioQuantumAccumulator, AudioSilencePacer,
    PipeWireAudioCapture, PipeWireAudioTarget, SilencePacingConfig, StandaloneAudioCaptureConfig,
    AUDIO_PTS_GAP_REANCHOR_NS, THROWBEAM_CAPTURE_NODE_LATENCY, THROWBEAM_CAPTURE_NODE_LATENCY_44K1,
    THROWBEAM_CAPTURE_NODE_LATENCY_48K, THROWBEAM_RESAMPLE_QUALITY, THROWBEAM_VIRTUAL_SINK_NAME,
};
pub use pw_video::{
    dup_fd_cloexec, BlitCompletionSignal, CapturedVideoEnvelope, PipeWireVideoCapture,
};
pub use session_guard::{
    probe_inhibit_portal_diagnostics, InhibitPortalDiagnostics, ScreenLockEvent, ScreenLockMonitor,
    SessionInhibitGuard, DEFAULT_INHIBIT_REASON,
};
pub use settings::{
    default_settings_path, UserSettings, UserSettingsStore, MAX_SETTINGS_FILE_BYTES,
    SETTINGS_FILENAME,
};

/// Real-time wireless link quality and signal strength parsed from `/proc/net/wireless`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WifiLinkMetrics {
    pub has_wifi: bool,
    pub interface: String,
    /// 0..70 on standard Linux `cfg80211` drivers.
    pub link_quality: i32,
    /// RSSI in dBm (e.g., `-48` dBm = strong, `-70` dBm = weak).
    pub signal_dbm: i32,
}

impl WifiLinkMetrics {
    /// Reads `/proc/net/wireless` without root privileges or heap buffering to inspect active Wi-Fi signal metrics.
    pub fn read_from_proc() -> Self {
        use std::io::Read;

        let Ok(mut file) = std::fs::File::open("/proc/net/wireless") else {
            return Self::default();
        };
        let mut buf = [0u8; 2048];
        let mut total = 0usize;
        while total < buf.len() {
            match file.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Self::default(),
            }
        }
        let Ok(contents) = std::str::from_utf8(&buf[..total]) else {
            return Self::default();
        };
        Self::parse_proc_net_wireless(contents)
    }

    /// Parses the content of `/proc/net/wireless` without intermediate `Vec` allocations.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use throwbeam_linux::WifiLinkMetrics;
    ///
    /// let strong = "\
    /// Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
    ///  face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
    /// wlan0: 0000   62.  -48.  -256        0      0      0      0      0        0
    /// ";
    /// let metrics = WifiLinkMetrics::parse_proc_net_wireless(strong);
    /// assert!(metrics.has_wifi);
    /// assert_eq!(metrics.interface, "wlan0");
    /// assert_eq!(metrics.link_quality, 62);
    /// assert_eq!(metrics.signal_dbm, -48);
    /// assert_eq!(metrics.recommended_initial_resolution(), "1080p");
    ///
    /// let weak = "\
    /// Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
    ///  face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
    /// wlp2s0: 0000   31.  -72.  -256        0      0      0      0      0        0
    /// ";
    /// let weak_metrics = WifiLinkMetrics::parse_proc_net_wireless(weak);
    /// assert_eq!(weak_metrics.recommended_initial_resolution(), "720p");
    /// ```
    pub fn parse_proc_net_wireless(contents: &str) -> Self {
        for line in contents.lines() {
            let Some((iface_part, rest)) = line.split_once(':') else {
                continue;
            };
            let iface = iface_part.trim();
            if iface.is_empty() {
                continue;
            }
            let mut fields = rest.split_whitespace();
            let (Some(_status), Some(link_raw), Some(level_raw)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let link_str = link_raw.trim_end_matches('.');
            let level_str = level_raw.trim_end_matches('.');

            let (Ok(link_val), Ok(mut level_val)) =
                (link_str.parse::<i32>(), level_str.parse::<i32>())
            else {
                continue;
            };

            if level_val > 0 {
                level_val -= 256;
            }

            return Self {
                has_wifi: true,
                interface: iface.to_string(),
                link_quality: link_val,
                signal_dbm: level_val,
            };
        }
        Self::default()
    }

    /// Picks the initial streaming resolution (`"1080p"` vs `"720p"`) based on `/proc/net/wireless`
    /// signal strength (`RSSI >= -63 dBm` and `link_quality >= 46/70` -> `1080p60`).
    pub fn recommended_initial_resolution(&self) -> &'static str {
        if !self.has_wifi {
            // Wired Ethernet or local loopback: start at 1080p60
            return "1080p";
        }
        if self.signal_dbm >= -63 && self.link_quality >= 46 {
            "1080p"
        } else {
            "720p"
        }
    }
}

/// Linux H.264 encoder backend (zero bundled H.264 codec binaries; runtime `dlopen` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinuxCodecBackend {
    /// Direct `libva` VA-API hardware encoder (`/dev/dri/renderD128` Intel / AMD).
    VaApiHardware,
    /// Dynamic `libnvidia-encode.so.1` NVENC hardware encoder (stub on hosts without NVENC).
    NvencHardware,
    /// Runtime-loaded Cisco pre-compiled BSD-licensed `libopenh264.so.8` software fallback.
    CiscoOpenH264Fallback,
    /// Runtime-loaded `libx264` (`X264_BUILD` 165/164/163) software fallback (`x264-dlopen` feature).
    X264Fallback,
}

/// Probes available H.264 encoders on the current Linux host.
pub fn probe_linux_h264_backends() -> Vec<LinuxCodecBackend> {
    let mut backends = Vec::new();
    for node in ["/dev/dri/renderD128", "/dev/dri/renderD129"] {
        if Path::new(node).exists() {
            backends.push(LinuxCodecBackend::VaApiHardware);
            break;
        }
    }
    if probe_nvenc_availability().available {
        backends.push(LinuxCodecBackend::NvencHardware);
    }
    backends.push(LinuxCodecBackend::CiscoOpenH264Fallback);
    if probe_x264_diagnostics().available {
        backends.push(LinuxCodecBackend::X264Fallback);
    }
    backends
}

/// Lightweight synchronous PipeWire `FrameSource` adapter (used by trait-level unit tests;
/// live zero-copy casting uses [`LinuxCastPipeline`] driving `AirPlay2Session` + `TokioAirPlay2Client`).
#[cfg(test)]
pub struct LinuxPipeWireFrameSource {
    target_mode: CaptureTargetMode,
    running: bool,
    sequence: u64,
    keyframe_requested: bool,
}

#[cfg(test)]
impl LinuxPipeWireFrameSource {
    pub fn new(target_mode: CaptureTargetMode) -> Self {
        Self {
            target_mode,
            running: false,
            sequence: 0,
            keyframe_requested: true,
        }
    }
}

#[cfg(test)]
impl FrameSource for LinuxPipeWireFrameSource {
    fn target_mode(&self) -> &CaptureTargetMode {
        &self.target_mode
    }

    fn start(&mut self) -> Result<(), CoreError> {
        self.running = true;
        self.keyframe_requested = true;
        Ok(())
    }

    fn poll_frame(&mut self) -> Result<Option<VideoFrame>, CoreError> {
        if !self.running {
            return Ok(None);
        }
        let (width, height) = match &self.target_mode {
            CaptureTargetMode::VirtualExtendedDisplay { width, height, .. } => (*width, *height),
            _ => (1920, 1080),
        };
        let is_keyframe = self.keyframe_requested || self.sequence.is_multiple_of(120);
        self.keyframe_requested = false;
        let seq = self.sequence;
        self.sequence += 1;

        Ok(Some(VideoFrame {
            sequence: seq,
            width,
            height,
            pts_ns: seq * 16_666_667,
            is_keyframe,
            format: PixelFormat::Nv12,
            handle: ZeroCopyBufferHandle::DmaBuf {
                fd: -1,
                stride: width,
                offset: 0,
                drm_modifier: 0,
            },
            inline_payload: Vec::new(),
        }))
    }

    fn request_keyframe(&mut self) -> Result<(), CoreError> {
        self.keyframe_requested = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), CoreError> {
        self.running = false;
        Ok(())
    }
}

/// Lightweight synchronous PipeWire `AudioSource` adapter (live per-app audio capture uses
/// [`PipeWireAudioCapture`] via [`LinuxCastPipeline`]).
#[cfg(test)]
pub struct LinuxPipeWireIsolatedAudioSource {
    isolation_target: AudioIsolationTarget,
    running: bool,
    sequence: u64,
}

#[cfg(test)]
impl LinuxPipeWireIsolatedAudioSource {
    pub fn new(isolation_target: AudioIsolationTarget) -> Self {
        Self {
            isolation_target,
            running: false,
            sequence: 0,
        }
    }
}

#[cfg(test)]
impl AudioSource for LinuxPipeWireIsolatedAudioSource {
    fn isolation_target(&self) -> &AudioIsolationTarget {
        &self.isolation_target
    }

    fn start(&mut self) -> Result<(), CoreError> {
        self.running = true;
        Ok(())
    }

    fn poll_audio(&mut self) -> Result<Option<AudioFrame>, CoreError> {
        if !self.running {
            return Ok(None);
        }
        let seq = self.sequence;
        self.sequence += 1;
        // 352 stereo 16-bit samples = 1408 bytes at 44,100 Hz (AirPlay 2 ALAC frame quantum)
        Ok(Some(AudioFrame {
            sequence: seq,
            sample_rate: 44_100,
            channels: 2,
            samples_per_channel: 352,
            pts_ns: (seq * 352 * 1_000_000_000) / 44_100,
            format: AudioFormat::PcmS16Le,
            payload: vec![0u8; 1408],
        }))
    }

    fn stop(&mut self) -> Result<(), CoreError> {
        self.running = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proc_net_wireless_rssi_parsing_and_adaptive_resolution() {
        let strong_sample = "\
Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
wlan0: 0000   62.  -48.  -256        0      0      0      0      0        0
";
        let m_strong = WifiLinkMetrics::parse_proc_net_wireless(strong_sample);
        assert!(m_strong.has_wifi);
        assert_eq!(m_strong.interface, "wlan0");
        assert_eq!(m_strong.link_quality, 62);
        assert_eq!(m_strong.signal_dbm, -48);
        assert_eq!(m_strong.recommended_initial_resolution(), "1080p");

        let weak_sample = "\
Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE
 face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22
wlp2s0: 0000   31.  -72.  -256        0      0      0      0      0        0
";
        let m_weak = WifiLinkMetrics::parse_proc_net_wireless(weak_sample);
        assert!(m_weak.has_wifi);
        assert_eq!(m_weak.interface, "wlp2s0");
        assert_eq!(m_weak.link_quality, 31);
        assert_eq!(m_weak.signal_dbm, -72);
        assert_eq!(m_weak.recommended_initial_resolution(), "720p");
    }

    #[test]
    fn test_linux_single_window_and_isolated_audio_sources() {
        let mut frame_src = LinuxPipeWireFrameSource::new(CaptureTargetMode::SingleWindow {
            window_id: 0x104002,
            app_id: Some("org.mozilla.firefox".to_string()),
            title_hint: Some("Presentation Deck".to_string()),
            isolate_app_audio: true,
        });
        frame_src.start().expect("start frame source");
        let frame = frame_src
            .poll_frame()
            .expect("poll frame")
            .expect("first frame");
        assert!(frame.is_keyframe);
        assert_eq!(frame.width, 1920);
        assert_eq!(frame.height, 1080);
        frame_src.stop().expect("stop frame source");

        let mut audio_src =
            LinuxPipeWireIsolatedAudioSource::new(AudioIsolationTarget::PipeWireNode {
                node_id: 68,
                app_name: Some("Firefox".to_string()),
            });
        audio_src.start().expect("start audio source");
        let af = audio_src
            .poll_audio()
            .expect("poll audio")
            .expect("first audio frame");
        assert_eq!(af.sample_rate, 44_100);
        assert_eq!(af.samples_per_channel, 352);
        assert_eq!(af.payload.len(), 1408);
        audio_src.stop().expect("stop audio source");
    }
}
