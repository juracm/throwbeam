// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Privacy-safe Linux host diagnostics and deterministic PII/secret scrubbing.
//!
//! Collects Wayland/D-Bus session health, PipeWire versions, DRM render nodes, VA-API,
//! OpenH264, and libx264 capabilities, Adaptive Bitrate (ABR) readiness, non-destructive
//! PTP/NTP UDP timing port readiness, portal-independent audio-only/speaker discovery readiness,
//! Wi-Fi RSSI metrics, and persisted-state presence into a [`DoctorReport`], scrubbing hostnames,
//! usernames, home paths, private LAN IPs, MAC addresses, `.local` mDNS names, and cryptographic
//! secrets before display or export.

use std::cell::Cell;
use std::env;
use std::fs;
use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{ChildStdout, Command, Stdio};
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use pipewire as pw;
use pw::types::ObjectType;
use serde::{Deserialize, Serialize};
use throwbeam_core::{CaptureTargetMode, CredentialVault, TimingProtocolPreference};

use crate::encoder::nvenc::{probe_nvenc_availability, NvencProbeInfo};
use crate::encoder::openh264::{probe_openh264_diagnostics, OpenH264Diagnostics};
use crate::encoder::vaapi::{probe_vaapi_diagnostics, VaApiDiagnostics};
use crate::encoder::{probe_x264_diagnostics, X264Diagnostics};
use crate::hardening::{
    probe_process_hardening_status, resolve_trusted_system_binary, ProcessHardeningReport,
};
use crate::mpris::{probe_mpris_diagnostics, MprisDiagnostics};
use crate::portal::PortalRestoreTokenStore;
use crate::session_guard::{probe_inhibit_portal_diagnostics, InhibitPortalDiagnostics};
use crate::settings::default_settings_path;
use crate::WifiLinkMetrics;

/// IEEE 1588 PTPv2 Event UDP port.
pub const PTP_EVENT_UDP_PORT: u16 = 319;
/// IEEE 1588 PTPv2 General UDP port.
pub const PTP_GENERAL_UDP_PORT: u16 = 320;
/// RFC 6762 IPv4 mDNS shared UDP port.
pub const MDNS_UDP_PORT: u16 = 5353;

const AVAHI_DBUS_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const PIPEWIRE_AUDIO_LOOP_TIMEOUT: Duration = Duration::from_millis(600);
const PIPEWIRE_AUDIO_PROBE_TIMEOUT: Duration = Duration::from_millis(800);
const PACTL_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_CMD_STDOUT_BYTES: usize = 512 * 1024;
const CMD_POLL_SLICE: Duration = Duration::from_millis(10);

/// Privacy-safe diagnostic report shared by `throwbeam-cli doctor [--bundle] [--json]`
/// and the `throwbeam-gui` Engine Inspector **Copy Report** button.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub crate_version: String,
    pub rustc_version: String,
    pub os_pretty_name: String,
    pub kernel_release: String,
    pub env_health: EnvHealthDiagnostics,
    pub pipewire: PipeWireDiagnostics,
    pub dri_render_nodes: Vec<String>,
    pub vaapi: VaApiDiagnostics,
    pub openh264: OpenH264Diagnostics,
    pub x264: X264Diagnostics,
    pub status_notifier_watcher_available: bool,
    pub wifi: WifiDiagnostics,
    pub state_presence: StatePresenceDiagnostics,
    /// Non-destructive IEEE 1588 PTP UDP `319`/`320` probe and automatic NTP fallback readiness.
    #[serde(default)]
    pub timing: TimingDiagnostics,
    /// Per-encoder dynamic bitrate reconfiguration readiness for Closed-Loop Adaptive Bitrate (ABR).
    #[serde(default)]
    pub adaptive_bitrate: AdaptiveBitrateDiagnostics,
    /// Portal-independent PipeWire/PulseAudio monitor and wireless speaker discovery readiness.
    #[serde(default)]
    pub audio_only: AudioOnlyDiagnostics,
    /// Runtime NVIDIA NVENC H.264 hardware encoder availability (experimental).
    #[serde(default)]
    pub nvenc: NvencProbeInfo,
    /// `org.freedesktop.portal.Inhibit` availability for idle/sleep inhibition and lock-screen privacy.
    #[serde(default)]
    pub inhibit_portal: InhibitPortalDiagnostics,
    /// Privacy-safe MPRIS2 "Now Playing" watcher readiness (counts only; zero track titles/paths).
    #[serde(default)]
    pub mpris: MprisDiagnostics,
    /// Process runtime core-dump suppression (`RLIMIT_CORE=0`, `xdg-desktop-portal` compatible) and vault/settings permission posture.
    #[serde(default)]
    pub security_posture: SecurityPostureDiagnostics,
}

/// Host process runtime hardening and local secret-storage permissions posture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityPostureDiagnostics {
    /// Process runtime core-dump suppression (`RLIMIT_CORE = 0`, keeping `PR_SET_DUMPABLE` intact for `xdg-desktop-portal`) status.
    pub process_hardening: ProcessHardeningReport,
    /// Whether a credential vault file exists at the standard XDG config location.
    pub credential_vault_present: bool,
    /// Octal Unix mode of the credential vault file (e.g. `"0600"`), if present.
    pub credential_vault_mode: Option<String>,
    /// `true` when the credential vault is absent or a regular non-symlink `0600` file.
    pub credential_vault_mode_0600: bool,
    /// `true` when the credential vault path is a symlink (security warning).
    pub credential_vault_is_symlink: bool,
    /// Whether `settings.json` exists at the standard XDG config location.
    pub settings_present: bool,
    /// Octal Unix mode of `settings.json` (e.g. `"0600"`), if present.
    pub settings_mode: Option<String>,
    /// `true` when `settings.json` is absent or a regular non-symlink `0600` file.
    pub settings_mode_0600: bool,
    /// Concise, PII-free summary of process and local secret-storage security posture.
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvHealthDiagnostics {
    pub xdg_session_type: String,
    pub wayland_display_set: bool,
    pub running_in_snap: bool,
    pub xdg_runtime_dir_valid: bool,
    pub dbus_session_bus_set: bool,
    pub dbus_session_bus_reachable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeWireDiagnostics {
    pub library_version: String,
    pub headers_version: String,
    pub daemon_socket_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiDiagnostics {
    pub has_wifi: bool,
    pub signal_dbm: i32,
    pub link_quality: i32,
    pub recommended_resolution: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatePresenceDiagnostics {
    pub credential_vault_present: bool,
    pub monitor_restore_token_present: bool,
    pub window_restore_token_present: bool,
    pub virtual_restore_token_present: bool,
}

/// Outcome of a non-destructive local UDP port bind check (such as IEEE 1588 PTP ports `319`/`320`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpPortProbeStatus {
    /// Local UDP port bound cleanly and was released immediately.
    Bindable,
    /// Kernel refused bind because the port is privileged (`EACCES` / `EPERM`).
    #[default]
    RestrictedPrivileged,
    /// Another local timing daemon (e.g., `ptp4l`, `nqptp`, `chronyd`) already holds the port (`EADDRINUSE`).
    BusyInUse,
    /// Local bind failed for another non-fatal OS or sandbox reason.
    Unavailable,
}

impl UdpPortProbeStatus {
    /// Returns a stable snake_case status label matching JSON serialization.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bindable => "bindable",
            Self::RestrictedPrivileged => "restricted_privileged",
            Self::BusyInUse => "busy_in_use",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Non-destructive IEEE 1588 PTP (`UDP 319`/`320`) vs automatic unprivileged NTP timing diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimingDiagnostics {
    /// Non-destructive bind status for IEEE 1588 PTP event port (`UDP 319`).
    pub ptp_event_port_319: UdpPortProbeStatus,
    /// Non-destructive bind status for IEEE 1588 PTP general port (`UDP 320`).
    pub ptp_general_port_320: UdpPortProbeStatus,
    /// True only when both local UDP ports `319` and `320` can be bound by this process.
    pub ptp_ports_available: bool,
    /// Linux kernel `net.ipv4.ip_unprivileged_port_start` sysctl value, if readable.
    pub unprivileged_port_start: Option<u16>,
    /// Effective `THROWBEAM_TIMING_PROTOCOL` preference label.
    pub configured_preference: String,
    /// Effective host timing strategy (`"ptp_available"`, `"ntp_fallback"`, `"ntp_only"`,
    /// or `"ptp_only_unavailable"`).
    pub effective_mode: String,
    /// True when ThrowBeam will automatically use unprivileged NTP timing fallback.
    pub ntp_fallback_active: bool,
    /// Concise, human-readable timing readiness summary.
    pub summary: String,
}

impl Default for TimingDiagnostics {
    fn default() -> Self {
        classify_timing_diagnostics(
            UdpPortProbeStatus::RestrictedPrivileged,
            UdpPortProbeStatus::RestrictedPrivileged,
            None,
            TimingProtocolPreference::default(),
        )
    }
}

/// Per-encoder live dynamic bitrate reconfiguration readiness for Closed-Loop Adaptive Bitrate (ABR).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncoderAbrReadiness {
    /// Encoder backend identifier (`"vaapi"`, `"openh264"`, or `"libx264"`).
    pub backend: String,
    /// Whether this encoder backend was detected on the host.
    pub encoder_available: bool,
    /// Whether mid-stream dynamic bitrate updates (`H264VideoEncoder::update_bitrate`) are ready.
    pub dynamic_bitrate_ready: bool,
    /// Underlying bitrate reconfiguration mechanism used by this backend.
    pub mechanism: String,
    /// Concise human-readable readiness note.
    pub detail: String,
}

/// Host-wide Closed-Loop Adaptive Bitrate (ABR) readiness across VA-API, OpenH264, and libx264.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptiveBitrateDiagnostics {
    /// True when at least one detected H.264 encoder supports mid-stream bitrate reconfiguration.
    pub any_encoder_ready: bool,
    /// Highest-priority ABR-ready encoder backend (`"vaapi"`, `"openh264"`, or `"libx264"`), if any.
    pub preferred_ready_backend: Option<String>,
    /// VA-API hardware encoder ABR readiness (`VAEncMiscParameterTypeRateControl` + HRD).
    pub vaapi: EncoderAbrReadiness,
    /// Cisco OpenH264 software fallback ABR readiness (`SetOption(ENCODER_OPTION_BITRATE)`).
    pub openh264: EncoderAbrReadiness,
    /// Runtime-loaded `libx264` software fallback ABR readiness (`x264_encoder_reconfig`).
    pub x264: EncoderAbrReadiness,
}

/// Discovery readiness for primary wireless displays (`_airplay._tcp`) and audio-only speakers (`_raop._tcp`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeakerDiscoveryDiagnostics {
    /// Whether `org.freedesktop.Avahi` has an active owner on the system D-Bus.
    pub avahi_dbus_available: bool,
    /// Whether a shared IPv4 mDNS UDP `5353` (`SO_REUSEADDR`) socket can be bound locally.
    pub mdns_udp_5353_bindable: bool,
    /// Discovery readiness for primary wireless display services (`_airplay._tcp`).
    pub display_service_ready: bool,
    /// Discovery readiness for audio-only speaker services (`_raop._tcp`).
    pub raop_service_ready: bool,
    /// Active discovery transports available on this host (`"avahi-dbus"`, `"mdns-udp-5353"`).
    pub available_transports: Vec<String>,
    /// Concise human-readable discovery readiness note.
    pub summary: String,
}

/// Portal-independent audio-only speaker casting readiness (PipeWire / PulseAudio monitors + discovery).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioOnlyDiagnostics {
    /// True when audio-only speaker casting can capture desktop audio without a Wayland ScreenCast portal.
    pub ready: bool,
    /// Always `false`: confirms audio-only speaker casting does not require a Wayland ScreenCast portal session.
    pub requires_wayland_portal: bool,
    /// True when a PipeWire audio sink monitor or PulseAudio `.monitor` source is available.
    pub audio_monitor_available: bool,
    /// True when a non-destructive PipeWire registry connection succeeded.
    pub pipewire_daemon_reachable: bool,
    /// Number of PipeWire `Audio/Sink` / `Audio/Duplex` nodes providing monitor capture.
    pub pipewire_audio_sink_count: u32,
    /// Number of PipeWire monitor ports (`port.monitor = true`) observed during registry sync.
    pub pipewire_monitor_port_count: u32,
    /// Number of currently active PipeWire `Stream/Output/Audio` playback streams.
    pub pipewire_active_playback_streams: u32,
    /// True when a PulseAudio / `pipewire-pulse` compatibility socket or `$PULSE_SERVER` is present.
    pub pulseaudio_socket_present: bool,
    /// Number of PulseAudio `.monitor` capture sources reported by `pactl` (0 if absent/unreachable).
    pub pulseaudio_monitor_source_count: u32,
    /// Primary display (`_airplay._tcp`) and audio-only speaker (`_raop._tcp`) discovery readiness.
    pub speaker_discovery: SpeakerDiscoveryDiagnostics,
    /// Concise human-readable audio-only readiness summary.
    pub summary: String,
}

impl Default for AudioOnlyDiagnostics {
    fn default() -> Self {
        evaluate_audio_only_readiness(
            false,
            0,
            0,
            0,
            false,
            0,
            evaluate_speaker_discovery_readiness(false, false),
        )
    }
}

/// Checks whether `org.freedesktop.Avahi` has an active owner on the system D-Bus.
pub async fn is_avahi_dbus_available() -> bool {
    let check = async {
        let Ok(conn) = ashpd::zbus::Connection::system().await else {
            return false;
        };
        let Ok(proxy) = ashpd::zbus::fdo::DBusProxy::new(&conn).await else {
            return false;
        };
        let Ok(name) = ashpd::zbus::names::BusName::try_from("org.freedesktop.Avahi") else {
            return false;
        };
        proxy.name_has_owner(name).await.unwrap_or(false)
    };
    tokio::time::timeout(AVAHI_DBUS_PROBE_TIMEOUT, check)
        .await
        .unwrap_or(false)
}

/// Non-destructively tests whether a shared IPv4 mDNS socket (`0.0.0.0:5353`, `SO_REUSEADDR`)
/// can be bound locally, then immediately closes it.
pub fn probe_mdns_udp_5353_bindable() -> bool {
    // SAFETY: `libc::socket` with standard `AF_INET` / `SOCK_DGRAM | SOCK_CLOEXEC` arguments has
    // no pointer preconditions; negative return values are checked immediately below.
    let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return false;
    }
    // SAFETY: `raw_fd >= 0` was freshly created by `libc::socket` and has no other owner, so
    // transferring exclusive ownership to `OwnedFd` ensures deterministic close on drop.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned_fd.as_raw_fd();

    let reuse: libc::c_int = 1;
    // SAFETY: `fd` is owned by live `owned_fd`, and `&reuse` points to a valid `libc::c_int`
    // of exact size `size_of::<libc::c_int>()`.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&reuse as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };

    // SAFETY: `libc::sockaddr_in` is a C POD struct for which an all-zero bit pattern is valid
    // before populating `sin_family`, `sin_port`, and `sin_addr`.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = MDNS_UDP_PORT.to_be();
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(Ipv4Addr::UNSPECIFIED.octets()),
    };

    // SAFETY: `fd` is owned by live `owned_fd`, and `&addr` points to an initialized
    // `libc::sockaddr_in` with its exact byte length passed to `libc::bind`.
    let rc_bind = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    rc_bind == 0
}

fn probe_udp_port_status(port: u16) -> UdpPortProbeStatus {
    match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
        Ok(_sock) => UdpPortProbeStatus::Bindable,
        Err(err) => match err.kind() {
            ErrorKind::PermissionDenied => UdpPortProbeStatus::RestrictedPrivileged,
            ErrorKind::AddrInUse => UdpPortProbeStatus::BusyInUse,
            _ => UdpPortProbeStatus::Unavailable,
        },
    }
}

fn read_unprivileged_port_start() -> Option<u16> {
    fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
}

const fn timing_preference_label(preference: TimingProtocolPreference) -> &'static str {
    match preference {
        TimingProtocolPreference::NtpWithPtpFallback => "ntp_with_ptp_fallback",
        TimingProtocolPreference::PtpWithNtpFallback => "ptp_with_ntp_fallback",
        TimingProtocolPreference::NtpOnly => "ntp_only",
        TimingProtocolPreference::PtpOnly => "ptp_only",
    }
}

/// Classifies local IEEE 1588 PTP (`UDP 319`/`320`) vs automatic unprivileged NTP timing fallback
/// readiness from probed port states, kernel sysctl, and `THROWBEAM_TIMING_PROTOCOL` preference.
pub fn classify_timing_diagnostics(
    port_319: UdpPortProbeStatus,
    port_320: UdpPortProbeStatus,
    unprivileged_port_start: Option<u16>,
    preference: TimingProtocolPreference,
) -> TimingDiagnostics {
    let ptp_ports_available =
        port_319 == UdpPortProbeStatus::Bindable && port_320 == UdpPortProbeStatus::Bindable;
    let configured_preference = timing_preference_label(preference).to_string();

    let (effective_mode, ntp_fallback_active, summary) = if ptp_ports_available {
        match preference {
            TimingProtocolPreference::NtpOnly => (
                "ntp_only".to_string(),
                true,
                "Configured for NTP-only timing (local PTP UDP 319/320 ports bindable)".to_string(),
            ),
            TimingProtocolPreference::PtpOnly => (
                "ptp_available".to_string(),
                false,
                "Local PTP UDP 319/320 ports bindable (configured for PTP-only timing; automatic NTP fallback disabled)"
                    .to_string(),
            ),
            TimingProtocolPreference::NtpWithPtpFallback
            | TimingProtocolPreference::PtpWithNtpFallback => (
                "ptp_available".to_string(),
                false,
                "Local PTP UDP 319/320 ports bindable (automatic NTP fallback remains ready if receiver requires NTP)"
                    .to_string(),
            ),
        }
    } else {
        let port_cause = if port_319 == UdpPortProbeStatus::BusyInUse
            || port_320 == UdpPortProbeStatus::BusyInUse
        {
            "PTP UDP 319/320 busy (in use by another local timing service)".to_string()
        } else if port_319 == UdpPortProbeStatus::RestrictedPrivileged
            || port_320 == UdpPortProbeStatus::RestrictedPrivileged
        {
            let threshold = unprivileged_port_start.unwrap_or(1024);
            format!("PTP UDP 319/320 restricted (privileged ports < {threshold})")
        } else {
            "PTP UDP 319/320 unavailable".to_string()
        };

        match preference {
            TimingProtocolPreference::PtpOnly => (
                "ptp_only_unavailable".to_string(),
                false,
                format!(
                    "{port_cause}; automatic NTP fallback disabled by THROWBEAM_TIMING_PROTOCOL=ptp-only"
                ),
            ),
            TimingProtocolPreference::NtpOnly => (
                "ntp_only".to_string(),
                true,
                format!("{port_cause}; configured for NTP-only timing"),
            ),
            TimingProtocolPreference::PtpWithNtpFallback => (
                "ntp_fallback".to_string(),
                true,
                format!(
                    "{port_cause}; ThrowBeam uses outbound unprivileged port-override PTP with automatic NTP timing fallback"
                ),
            ),
            TimingProtocolPreference::NtpWithPtpFallback => (
                "ntp_fallback".to_string(),
                true,
                format!(
                    "{port_cause}; ThrowBeam will automatically use unprivileged NTP timing fallback"
                ),
            ),
        }
    };

    TimingDiagnostics {
        ptp_event_port_319: port_319,
        ptp_general_port_320: port_320,
        ptp_ports_available,
        unprivileged_port_start,
        configured_preference,
        effective_mode,
        ntp_fallback_active,
        summary,
    }
}

/// Non-destructively probes local UDP ports `319` and `320` and reports whether IEEE 1588 PTP
/// ports are bindable or ThrowBeam will automatically use unprivileged NTP timing fallback.
///
/// Never fails `doctor` when ports `319`/`320` are privileged or already held by another daemon.
pub fn probe_timing_diagnostics() -> TimingDiagnostics {
    let port_319 = probe_udp_port_status(PTP_EVENT_UDP_PORT);
    let port_320 = probe_udp_port_status(PTP_GENERAL_UDP_PORT);
    let unprivileged_port_start = read_unprivileged_port_start();
    let preference = TimingProtocolPreference::from_env();
    classify_timing_diagnostics(port_319, port_320, unprivileged_port_start, preference)
}

/// Evaluates per-encoder Closed-Loop Adaptive Bitrate (ABR) dynamic bitrate reconfiguration
/// readiness across VA-API, OpenH264, and libx264.
pub fn evaluate_adaptive_bitrate_readiness(
    vaapi: &VaApiDiagnostics,
    openh264: &OpenH264Diagnostics,
    x264: &X264Diagnostics,
) -> AdaptiveBitrateDiagnostics {
    let vaapi_bitrate_rc_modes: Vec<&str> = vaapi
        .rate_control_modes
        .iter()
        .map(String::as_str)
        .filter(|m| matches!(*m, "CBR" | "VBR"))
        .collect();
    let vaapi_ready = vaapi.available && !vaapi_bitrate_rc_modes.is_empty();
    let vaapi_detail = if vaapi_ready {
        format!("ready ({})", vaapi_bitrate_rc_modes.join(", "))
    } else if vaapi.available {
        "driver exposes CQP-only rate control (no CBR/VBR dynamic bitrate control)".to_string()
    } else {
        "encoder unavailable".to_string()
    };
    let vaapi_abr = EncoderAbrReadiness {
        backend: "vaapi".to_string(),
        encoder_available: vaapi.available,
        dynamic_bitrate_ready: vaapi_ready,
        mechanism: "VAEncMiscParameterTypeRateControl + HRD".to_string(),
        detail: vaapi_detail,
    };

    let openh264_ready = openh264.available;
    let openh264_detail = if openh264_ready {
        match openh264.library_name.as_deref() {
            Some(lib) => format!("ready ({lib})"),
            None => "ready".to_string(),
        }
    } else {
        "encoder unavailable".to_string()
    };
    let openh264_abr = EncoderAbrReadiness {
        backend: "openh264".to_string(),
        encoder_available: openh264.available,
        dynamic_bitrate_ready: openh264_ready,
        mechanism: "SetOption(ENCODER_OPTION_BITRATE)".to_string(),
        detail: openh264_detail,
    };

    let x264_ready = x264.available;
    let x264_detail = if x264_ready {
        match (x264.library_name.as_deref(), x264.api_build) {
            (Some(lib), Some(build)) => format!("ready ({lib}, build {build})"),
            (Some(lib), None) => format!("ready ({lib})"),
            _ => "ready".to_string(),
        }
    } else if cfg!(feature = "x264-dlopen") {
        "encoder unavailable".to_string()
    } else {
        "disabled at compile time (x264-dlopen feature off)".to_string()
    };
    let x264_abr = EncoderAbrReadiness {
        backend: "libx264".to_string(),
        encoder_available: x264.available,
        dynamic_bitrate_ready: x264_ready,
        mechanism: "x264_encoder_reconfig".to_string(),
        detail: x264_detail,
    };

    let preferred_ready_backend = if vaapi_abr.dynamic_bitrate_ready {
        Some("vaapi".to_string())
    } else if openh264_abr.dynamic_bitrate_ready {
        Some("openh264".to_string())
    } else if x264_abr.dynamic_bitrate_ready {
        Some("libx264".to_string())
    } else {
        None
    };

    AdaptiveBitrateDiagnostics {
        any_encoder_ready: preferred_ready_backend.is_some(),
        preferred_ready_backend,
        vaapi: vaapi_abr,
        openh264: openh264_abr,
        x264: x264_abr,
    }
}

/// Evaluates primary wireless display (`_airplay._tcp`) and audio-only speaker (`_raop._tcp`)
/// discovery readiness from Avahi D-Bus and shared mDNS UDP `5353` probe results.
pub fn evaluate_speaker_discovery_readiness(
    avahi_dbus_available: bool,
    mdns_udp_5353_bindable: bool,
) -> SpeakerDiscoveryDiagnostics {
    let mut available_transports = Vec::new();
    if avahi_dbus_available {
        available_transports.push("avahi-dbus".to_string());
    }
    if mdns_udp_5353_bindable {
        available_transports.push("mdns-udp-5353".to_string());
    }

    let any_ready = !available_transports.is_empty();
    let summary = match (avahi_dbus_available, mdns_udp_5353_bindable) {
        (true, true) => {
            "Primary display and _raop._tcp speaker discovery ready via Avahi D-Bus and shared mDNS UDP 5353"
                .to_string()
        }
        (true, false) => {
            "Primary display and _raop._tcp speaker discovery ready via Avahi D-Bus (mDNS UDP 5353 not directly bindable)"
                .to_string()
        }
        (false, true) => {
            "Primary display and _raop._tcp speaker discovery ready via shared mDNS UDP 5353 (Avahi D-Bus unavailable)"
                .to_string()
        }
        (false, false) => {
            "Neither Avahi D-Bus nor shared mDNS UDP 5353 available for primary display / _raop._tcp discovery; use Direct-IP (--target / --direct-ip)"
                .to_string()
        }
    };

    SpeakerDiscoveryDiagnostics {
        avahi_dbus_available,
        mdns_udp_5353_bindable,
        display_service_ready: any_ready,
        raop_service_ready: any_ready,
        available_transports,
        summary,
    }
}

/// Counts `.monitor` audio capture sources from `LC_ALL=C pactl list short sources` output
/// without retaining raw source names, Bluetooth MACs, or device descriptions.
pub fn parse_pactl_monitor_sources_count(raw: &str) -> u32 {
    let mut count = 0u32;
    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let _index = cols.next();
        let Some(source_name) = cols.next() else {
            continue;
        };
        if source_name.to_ascii_lowercase().ends_with(".monitor") {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Combines portal-independent PipeWire/PulseAudio monitor probes with speaker discovery
/// readiness into [`AudioOnlyDiagnostics`].
pub fn evaluate_audio_only_readiness(
    pipewire_daemon_reachable: bool,
    pipewire_audio_sink_count: u32,
    pipewire_monitor_port_count: u32,
    pipewire_active_playback_streams: u32,
    pulseaudio_socket_present: bool,
    pulseaudio_monitor_source_count: u32,
    speaker_discovery: SpeakerDiscoveryDiagnostics,
) -> AudioOnlyDiagnostics {
    let pipewire_monitor_ready = pipewire_daemon_reachable
        && (pipewire_audio_sink_count > 0 || pipewire_monitor_port_count > 0);
    let pulseaudio_monitor_ready = pulseaudio_monitor_source_count > 0;
    let audio_monitor_available = pipewire_monitor_ready || pulseaudio_monitor_ready;
    let ready = audio_monitor_available || pipewire_daemon_reachable;

    let discovery_note = if speaker_discovery.raop_service_ready {
        "primary display + _raop._tcp speaker discovery ready"
    } else {
        "mDNS/Avahi discovery unavailable (use Direct-IP --target)"
    };

    let summary = if pipewire_monitor_ready {
        format!(
            "PipeWire audio monitor ready independently of Wayland ScreenCast portal ({pipewire_audio_sink_count} sink(s), {pipewire_monitor_port_count} monitor port(s)); {discovery_note}"
        )
    } else if pipewire_daemon_reachable {
        format!(
            "PipeWire daemon reachable independently of Wayland ScreenCast portal (ephemeral virtual sink available; 0 hardware sinks detected); {discovery_note}"
        )
    } else if pulseaudio_monitor_ready {
        format!(
            "PulseAudio monitor source ready independently of Wayland ScreenCast portal ({pulseaudio_monitor_source_count} .monitor source(s)); {discovery_note}"
        )
    } else if pulseaudio_socket_present {
        format!(
            "PulseAudio socket present without verified .monitor sources (PipeWire daemon unreachable; Wayland ScreenCast portal not required); {discovery_note}"
        )
    } else {
        format!(
            "No PipeWire daemon or PulseAudio monitor source detected (Wayland ScreenCast portal is not required for audio-only casting); {discovery_note}"
        )
    };

    AudioOnlyDiagnostics {
        ready,
        requires_wayland_portal: false,
        audio_monitor_available,
        pipewire_daemon_reachable,
        pipewire_audio_sink_count,
        pipewire_monitor_port_count,
        pipewire_active_playback_streams,
        pulseaudio_socket_present,
        pulseaudio_monitor_source_count,
        speaker_discovery,
        summary,
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct PipeWireAudioProbe {
    daemon_reachable: bool,
    audio_sink_count: u32,
    monitor_port_count: u32,
    active_playback_streams: u32,
}

fn pipewire_socket_path_exists() -> bool {
    let remote = env::var("PIPEWIRE_REMOTE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "pipewire-0".to_string());
    if Path::new(&remote).is_absolute() {
        return Path::new(&remote).exists();
    }
    for var in ["PIPEWIRE_RUNTIME_DIR", "XDG_RUNTIME_DIR"] {
        if let Ok(dir) = env::var(var) {
            if !dir.trim().is_empty() && Path::new(&dir).join(&remote).exists() {
                return true;
            }
        }
    }
    false
}

fn probe_pipewire_audio_monitor_on_core(
    mainloop: &pw::main_loop::MainLoopRc,
    core: &pw::core::CoreRc,
    timeout: Duration,
) -> PipeWireAudioProbe {
    let Ok(registry) = core.get_registry() else {
        return PipeWireAudioProbe::default();
    };

    let sink_count = Rc::new(Cell::new(0u32));
    let monitor_port_count = Rc::new(Cell::new(0u32));
    let playback_count = Rc::new(Cell::new(0u32));

    let sink_cb = Rc::clone(&sink_count);
    let monitor_cb = Rc::clone(&monitor_port_count);
    let playback_cb = Rc::clone(&playback_count);

    let _reg_listener = registry
        .add_listener_local()
        .global(move |global| {
            let Some(props) = global.props else {
                return;
            };
            if global.type_ == ObjectType::Node {
                match props.get("media.class") {
                    Some("Audio/Sink") | Some("Audio/Duplex") => {
                        sink_cb.set(sink_cb.get().saturating_add(1));
                    }
                    Some("Stream/Output/Audio") => {
                        playback_cb.set(playback_cb.get().saturating_add(1));
                    }
                    _ => {}
                }
            } else if global.type_ == ObjectType::Port && props.get("port.monitor") == Some("true")
            {
                monitor_cb.set(monitor_cb.get().saturating_add(1));
            }
        })
        .register();

    let Ok(sync_seq) = core.sync(0) else {
        return PipeWireAudioProbe::default();
    };

    let sync_done = Rc::new(Cell::new(false));
    let ml_timeout = mainloop.downgrade();
    let timeout_timer = mainloop.loop_().add_timer(move |_| {
        if let Some(ml) = ml_timeout.upgrade() {
            ml.quit();
        }
    });
    let armed_timeout = timeout.max(Duration::from_millis(1));
    if timeout_timer
        .update_timer(Some(armed_timeout), None)
        .into_result()
        .is_err()
    {
        return PipeWireAudioProbe::default();
    }

    let ml_done = mainloop.downgrade();
    let ml_err = mainloop.downgrade();
    let sync_done_cb = Rc::clone(&sync_done);
    let _core_listener = core
        .add_listener_local()
        .done(move |id, seq| {
            if id == pw::core::PW_ID_CORE && seq == sync_seq {
                sync_done_cb.set(true);
                if let Some(ml) = ml_done.upgrade() {
                    ml.quit();
                }
            }
        })
        .error(move |id, _seq, _res, _msg| {
            if id == pw::core::PW_ID_CORE {
                if let Some(ml) = ml_err.upgrade() {
                    ml.quit();
                }
            }
        })
        .register();

    mainloop.run();

    drop(timeout_timer);
    drop(_core_listener);
    drop(_reg_listener);
    drop(registry);

    if !sync_done.get() {
        return PipeWireAudioProbe::default();
    }

    PipeWireAudioProbe {
        daemon_reachable: true,
        audio_sink_count: sink_count.get(),
        monitor_port_count: monitor_port_count.get(),
        active_playback_streams: playback_count.get(),
    }
}

fn probe_pipewire_audio_monitor_blocking() -> PipeWireAudioProbe {
    let Ok(mainloop) = pw::main_loop::MainLoopRc::new(None) else {
        return PipeWireAudioProbe::default();
    };
    let Ok(context) = pw::context::ContextRc::new(&mainloop, None) else {
        return PipeWireAudioProbe::default();
    };
    let Ok(core) = context.connect_rc(None) else {
        return PipeWireAudioProbe::default();
    };
    probe_pipewire_audio_monitor_on_core(&mainloop, &core, PIPEWIRE_AUDIO_LOOP_TIMEOUT)
}

fn probe_pipewire_audio_monitor() -> PipeWireAudioProbe {
    if !pipewire_socket_path_exists() {
        return PipeWireAudioProbe::default();
    }
    let (tx, rx) = mpsc::sync_channel::<PipeWireAudioProbe>(1);
    let Ok(handle) = thread::Builder::new()
        .name("throwbeam-doctor-pw-audio".to_string())
        .spawn(move || {
            pw::init();
            let probe = probe_pipewire_audio_monitor_blocking();
            let _ = tx.send(probe);
        })
    else {
        return PipeWireAudioProbe::default();
    };

    match rx.recv_timeout(PIPEWIRE_AUDIO_PROBE_TIMEOUT) {
        Ok(probe) => {
            let _ = handle.join();
            probe
        }
        Err(_) => PipeWireAudioProbe::default(),
    }
}

fn is_pulseaudio_socket_present() -> bool {
    if env::var("PULSE_SERVER")
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    if let Ok(dir) = env::var("PULSE_RUNTIME_PATH") {
        if !dir.trim().is_empty() && Path::new(&dir).join("native").exists() {
            return true;
        }
    }
    if let Ok(dir) = env::var("XDG_RUNTIME_DIR") {
        if !dir.trim().is_empty() && Path::new(&dir).join("pulse").join("native").exists() {
            return true;
        }
    }
    false
}

fn set_fd_nonblocking(fd: libc::c_int) -> bool {
    // SAFETY: `fd` is a valid, open file descriptor owned by the caller; `F_GETFL` takes no extra args.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return false;
    }
    // SAFETY: `fd` is a valid, open file descriptor owned by the caller; `F_SETFL` takes one `c_int`.
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0 }
}

fn drain_nonblocking_stdout(
    stdout: &mut ChildStdout,
    out: &mut Vec<u8>,
    max_chunks: usize,
) -> bool {
    let mut buf = [0u8; 4096];
    for _ in 0..max_chunks {
        match stdout.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                if out.len() < MAX_CMD_STDOUT_BYTES {
                    let take = n.min(MAX_CMD_STDOUT_BYTES - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
    false
}

fn run_command_stdout_with_timeout(cmd: &mut Command, timeout: Duration) -> Option<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take();
    if let Some(ref s) = stdout {
        if !set_fd_nonblocking(s.as_raw_fd()) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    }

    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();

    loop {
        if let Some(ref mut s) = stdout {
            if drain_nonblocking_stdout(s, &mut out, 16) {
                stdout = None;
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    if let Some(ref mut s) = stdout {
                        // Child exited; drain any remaining kernel-buffered pipe bytes.
                        let _ = drain_nonblocking_stdout(s, &mut out, 256);
                    }
                    return Some(out);
                }
                return None;
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }

        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }

        let wait_dur = (deadline - now).min(CMD_POLL_SLICE);
        if let Some(ref s) = stdout {
            let wait_ms = wait_dur.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd: s.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` points to one valid, initialized `libc::pollfd` whose FD is owned by `stdout`.
            let _ = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        } else {
            thread::sleep(wait_dur);
        }
    }
}

fn probe_pulseaudio_monitor_source_count() -> u32 {
    if !is_pulseaudio_socket_present() {
        return 0;
    }
    let mut cmd = Command::new(resolve_trusted_system_binary("pactl"));
    cmd.args(["list", "short", "sources"]).env("LC_ALL", "C");
    run_command_stdout_with_timeout(&mut cmd, PACTL_PROBE_TIMEOUT)
        .map(|stdout| parse_pactl_monitor_sources_count(&String::from_utf8_lossy(&stdout)))
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default)]
struct FileModeInspection {
    present: bool,
    mode_octal: Option<String>,
    strict_0600: bool,
    is_symlink: bool,
}

fn inspect_private_file_mode(path: Option<&Path>) -> FileModeInspection {
    let Some(p) = path.filter(|p| p.is_absolute()) else {
        return FileModeInspection {
            present: false,
            mode_octal: None,
            strict_0600: true,
            is_symlink: false,
        };
    };
    let meta = match fs::symlink_metadata(p) {
        Ok(meta) => meta,
        Err(_) => {
            return FileModeInspection {
                present: false,
                mode_octal: None,
                strict_0600: true,
                is_symlink: false,
            };
        }
    };
    let is_symlink = meta.file_type().is_symlink();
    let mode_bits = meta.permissions().mode() & 0o777;
    let strict_0600 = !is_symlink && meta.file_type().is_file() && mode_bits == 0o600;
    FileModeInspection {
        present: true,
        mode_octal: Some(format!("{mode_bits:04o}")),
        strict_0600,
        is_symlink,
    }
}

/// Inspects process runtime core-dump suppression (`RLIMIT_CORE=0`, `xdg-desktop-portal`
/// compatible) and local vault / settings file permission posture at explicit paths without ever
/// retaining file paths in output.
pub fn probe_security_posture_at(
    vault_path: Option<&Path>,
    settings_path: Option<&Path>,
) -> SecurityPostureDiagnostics {
    let process_hardening = probe_process_hardening_status();
    let vault = inspect_private_file_mode(vault_path);
    let settings = inspect_private_file_mode(settings_path);

    let proc_note = if process_hardening.is_hardened() {
        if process_hardening.dumpable_disabled {
            "RLIMIT_CORE=0, dumpable=0 (warning: PR_SET_DUMPABLE=0 breaks xdg-desktop-portal)"
        } else {
            "RLIMIT_CORE=0 (core dumps disabled, xdg-desktop-portal compatible)"
        }
    } else if process_hardening.skipped_by_env {
        "coredump override env active (THROWBEAM_ALLOW_COREDUMP=1)"
    } else {
        "RLIMIT_CORE non-zero (core-dump suppression not active in this process)"
    };

    let vault_note = if !vault.present {
        "vault absent".to_string()
    } else if vault.is_symlink {
        "vault warning: symlink detected".to_string()
    } else if vault.strict_0600 {
        "vault mode 0600".to_string()
    } else {
        format!(
            "vault warning: loose mode {}",
            vault.mode_octal.as_deref().unwrap_or("unknown")
        )
    };

    let settings_note = if !settings.present {
        "settings absent".to_string()
    } else if settings.strict_0600 {
        "settings mode 0600".to_string()
    } else {
        format!(
            "settings mode {}",
            settings.mode_octal.as_deref().unwrap_or("unknown")
        )
    };

    SecurityPostureDiagnostics {
        process_hardening,
        credential_vault_present: vault.present,
        credential_vault_mode: vault.mode_octal,
        credential_vault_mode_0600: vault.strict_0600,
        credential_vault_is_symlink: vault.is_symlink,
        settings_present: settings.present,
        settings_mode: settings.mode_octal,
        settings_mode_0600: settings.strict_0600,
        summary: format!("{proc_note}; {vault_note}; {settings_note}"),
    }
}

/// Inspects process runtime hardening and default XDG credential vault / settings permission posture.
pub fn probe_security_posture() -> SecurityPostureDiagnostics {
    let vault_path = CredentialVault::default_path_checked().ok();
    let settings_path = default_settings_path().ok();
    probe_security_posture_at(vault_path.as_deref(), settings_path.as_deref())
}

/// Probes portal-independent PipeWire/PulseAudio audio monitor availability and primary display
/// (`_airplay._tcp`) / speaker (`_raop._tcp`) discovery readiness.
pub async fn probe_audio_only_diagnostics() -> AudioOnlyDiagnostics {
    let avahi_available = is_avahi_dbus_available().await;
    let mdns_bindable = probe_mdns_udp_5353_bindable();
    let speaker_discovery = evaluate_speaker_discovery_readiness(avahi_available, mdns_bindable);

    let (pw_probe, pulse_socket, pulse_monitors) = tokio::task::spawn_blocking(|| {
        let pw_probe = probe_pipewire_audio_monitor();
        let pulse_socket = is_pulseaudio_socket_present();
        let pulse_monitors = if pulse_socket {
            probe_pulseaudio_monitor_source_count()
        } else {
            0
        };
        (pw_probe, pulse_socket, pulse_monitors)
    })
    .await
    .unwrap_or_default();

    evaluate_audio_only_readiness(
        pw_probe.daemon_reachable,
        pw_probe.audio_sink_count,
        pw_probe.monitor_port_count,
        pw_probe.active_playback_streams,
        pulse_socket,
        pulse_monitors,
        speaker_discovery,
    )
}

/// Checks whether `org.kde.StatusNotifierWatcher` has an active owner on the session D-Bus
/// (e.g., Ubuntu AppIndicator / KDE Plasma). Returns `false` on vanilla GNOME without a tray
/// extension or when the session D-Bus is unreachable.
pub async fn is_status_notifier_watcher_available() -> bool {
    let Ok(conn) = ashpd::zbus::Connection::session().await else {
        return false;
    };
    let Ok(proxy) = ashpd::zbus::fdo::DBusProxy::new(&conn).await else {
        return false;
    };
    let Ok(name) = ashpd::zbus::names::BusName::try_from("org.kde.StatusNotifierWatcher") else {
        return false;
    };
    proxy.name_has_owner(name).await.unwrap_or(false)
}

async fn is_session_dbus_reachable() -> bool {
    ashpd::zbus::Connection::session().await.is_ok()
}

/// Collects a complete, privacy-safe [`DoctorReport`] for the current Linux host.
pub async fn collect_doctor_report() -> DoctorReport {
    let os_pretty_name = read_os_pretty_name();
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let rustc_version = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unavailable".to_string());

    let xdg_session_type = env::var("XDG_SESSION_TYPE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unset".to_string());
    let wayland_display_set = env::var("WAYLAND_DISPLAY")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let running_in_snap = env::var("SNAP").is_ok()
        || env::var("SNAP_NAME").is_ok()
        || env::var("XDG_RUNTIME_DIR")
            .map(|d| d.contains("snap."))
            .unwrap_or(false);

    let xdg_runtime_dir = env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let xdg_runtime_dir_valid =
        !xdg_runtime_dir.trim().is_empty() && Path::new(&xdg_runtime_dir).is_dir();
    let dbus_session_bus_set = env::var("DBUS_SESSION_BUS_ADDRESS")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let dbus_session_bus_reachable = is_session_dbus_reachable().await;
    let status_notifier_watcher_available = if dbus_session_bus_reachable {
        is_status_notifier_watcher_available().await
    } else {
        false
    };

    let pw_socket_present =
        !xdg_runtime_dir.is_empty() && Path::new(&xdg_runtime_dir).join("pipewire-0").exists();
    let pw_runtime_version = query_pipewire_library_version();
    let pipewire = PipeWireDiagnostics {
        library_version: pw_runtime_version,
        headers_version: format!(
            "{}.{}.{}",
            pipewire::sys::PW_MAJOR,
            pipewire::sys::PW_MINOR,
            pipewire::sys::PW_MICRO
        ),
        daemon_socket_present: pw_socket_present,
    };

    let mut dri_render_nodes = Vec::new();
    if let Ok(entries) = fs::read_dir("/dev/dri") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with("renderD") {
                    dri_render_nodes.push(format!("/dev/dri/{name}"));
                }
            }
        }
    }
    dri_render_nodes.sort();

    let vaapi = probe_vaapi_diagnostics();
    let nvenc = probe_nvenc_availability();
    let openh264 = probe_openh264_diagnostics();
    let x264 = probe_x264_diagnostics();
    let timing = probe_timing_diagnostics();
    let adaptive_bitrate = evaluate_adaptive_bitrate_readiness(&vaapi, &openh264, &x264);
    let audio_only = probe_audio_only_diagnostics().await;
    let inhibit_portal = probe_inhibit_portal_diagnostics().await;
    let mpris = probe_mpris_diagnostics().await;
    let security_posture = probe_security_posture();

    let wifi_raw = WifiLinkMetrics::read_from_proc();
    let wifi = WifiDiagnostics {
        has_wifi: wifi_raw.has_wifi,
        signal_dbm: wifi_raw.signal_dbm,
        link_quality: wifi_raw.link_quality,
        recommended_resolution: wifi_raw.recommended_initial_resolution().to_string(),
    };

    let cred_present = CredentialVault::default_path_checked().is_ok_and(|p| p.exists());
    let monitor_tok =
        PortalRestoreTokenStore::for_mode(&CaptureTargetMode::PrimaryMonitor { connector: None })
            .is_some_and(|store| store.has_token());
    let window_tok = if let Some(window_store) =
        PortalRestoreTokenStore::for_mode(&CaptureTargetMode::SingleWindow {
            window_id: 0,
            app_id: None,
            title_hint: None,
            isolate_app_audio: false,
        }) {
        // SingleWindow never persists restore tokens; self-heal any legacy leftover file on disk.
        let _ = window_store.clear();
        window_store.has_token()
    } else {
        false
    };
    let virtual_tok =
        PortalRestoreTokenStore::for_mode(&CaptureTargetMode::VirtualExtendedDisplay {
            name: "v".to_string(),
            width: 1920,
            height: 1080,
            refresh_hz: 60,
        })
        .is_some_and(|store| store.has_token());

    let report = DoctorReport {
        crate_version: env!("CARGO_PKG_VERSION").to_string(),
        rustc_version,
        os_pretty_name,
        kernel_release,
        env_health: EnvHealthDiagnostics {
            xdg_session_type,
            wayland_display_set,
            running_in_snap,
            xdg_runtime_dir_valid,
            dbus_session_bus_set,
            dbus_session_bus_reachable,
        },
        pipewire,
        dri_render_nodes,
        vaapi,
        openh264,
        x264,
        status_notifier_watcher_available,
        wifi,
        state_presence: StatePresenceDiagnostics {
            credential_vault_present: cred_present,
            monitor_restore_token_present: monitor_tok,
            window_restore_token_present: window_tok,
            virtual_restore_token_present: virtual_tok,
        },
        timing,
        adaptive_bitrate,
        audio_only,
        nvenc,
        inhibit_portal,
        mpris,
        security_posture,
    };

    report.scrubbed()
}

impl DoctorReport {
    /// Returns a deep privacy-redacted copy of this report using the current host's `$HOME`,
    /// `$USER`, and `/etc/hostname` context so both `doctor --json` and `doctor --bundle` carry
    /// zero local PII or network identifiers.
    pub fn scrubbed(&self) -> Self {
        let home = env::var("HOME").ok();
        let user = env::var("USER").ok();
        let hostname = fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        self.scrub_with_context(home.as_deref(), user.as_deref(), hostname.as_deref())
    }

    /// Returns a deterministic privacy-redacted copy of this report using injected `home`, `user`,
    /// and `hostname` context across every string field (including v0.2.0 timing, ABR, and
    /// audio-only/speaker discovery sections).
    pub fn scrub_with_context(
        &self,
        home: Option<&str>,
        user: Option<&str>,
        hostname: Option<&str>,
    ) -> Self {
        let scrub = |s: &str| scrub_sensitive_text_with_context(s, home, user, hostname);
        let scrub_opt = |opt: &Option<String>| opt.as_deref().map(scrub);
        let scrub_vec = |items: &[String]| items.iter().map(|s| scrub(s)).collect::<Vec<_>>();
        let scrub_abr_enc = |enc: &EncoderAbrReadiness| EncoderAbrReadiness {
            backend: scrub(&enc.backend),
            encoder_available: enc.encoder_available,
            dynamic_bitrate_ready: enc.dynamic_bitrate_ready,
            mechanism: scrub(&enc.mechanism),
            detail: scrub(&enc.detail),
        };

        Self {
            crate_version: scrub(&self.crate_version),
            rustc_version: scrub(&self.rustc_version),
            os_pretty_name: scrub(&self.os_pretty_name),
            kernel_release: scrub(&self.kernel_release),
            env_health: EnvHealthDiagnostics {
                xdg_session_type: scrub(&self.env_health.xdg_session_type),
                wayland_display_set: self.env_health.wayland_display_set,
                running_in_snap: self.env_health.running_in_snap,
                xdg_runtime_dir_valid: self.env_health.xdg_runtime_dir_valid,
                dbus_session_bus_set: self.env_health.dbus_session_bus_set,
                dbus_session_bus_reachable: self.env_health.dbus_session_bus_reachable,
            },
            pipewire: PipeWireDiagnostics {
                library_version: scrub(&self.pipewire.library_version),
                headers_version: scrub(&self.pipewire.headers_version),
                daemon_socket_present: self.pipewire.daemon_socket_present,
            },
            dri_render_nodes: scrub_vec(&self.dri_render_nodes),
            vaapi: VaApiDiagnostics {
                available: self.vaapi.available,
                render_node: scrub_opt(&self.vaapi.render_node),
                va_version: scrub_opt(&self.vaapi.va_version),
                driver_vendor: scrub_opt(&self.vaapi.driver_vendor),
                vpp_supported: self.vaapi.vpp_supported,
                h264_profiles: scrub_vec(&self.vaapi.h264_profiles),
                h264_entrypoints: scrub_vec(&self.vaapi.h264_entrypoints),
                rate_control_modes: scrub_vec(&self.vaapi.rate_control_modes),
                error: scrub_opt(&self.vaapi.error),
            },
            openh264: OpenH264Diagnostics {
                available: self.openh264.available,
                library_name: scrub_opt(&self.openh264.library_name),
            },
            x264: X264Diagnostics {
                available: self.x264.available,
                library_name: scrub_opt(&self.x264.library_name),
                api_build: self.x264.api_build,
            },
            status_notifier_watcher_available: self.status_notifier_watcher_available,
            wifi: WifiDiagnostics {
                has_wifi: self.wifi.has_wifi,
                signal_dbm: self.wifi.signal_dbm,
                link_quality: self.wifi.link_quality,
                recommended_resolution: scrub(&self.wifi.recommended_resolution),
            },
            state_presence: self.state_presence.clone(),
            timing: TimingDiagnostics {
                ptp_event_port_319: self.timing.ptp_event_port_319,
                ptp_general_port_320: self.timing.ptp_general_port_320,
                ptp_ports_available: self.timing.ptp_ports_available,
                unprivileged_port_start: self.timing.unprivileged_port_start,
                configured_preference: scrub(&self.timing.configured_preference),
                effective_mode: scrub(&self.timing.effective_mode),
                ntp_fallback_active: self.timing.ntp_fallback_active,
                summary: scrub(&self.timing.summary),
            },
            adaptive_bitrate: AdaptiveBitrateDiagnostics {
                any_encoder_ready: self.adaptive_bitrate.any_encoder_ready,
                preferred_ready_backend: scrub_opt(&self.adaptive_bitrate.preferred_ready_backend),
                vaapi: scrub_abr_enc(&self.adaptive_bitrate.vaapi),
                openh264: scrub_abr_enc(&self.adaptive_bitrate.openh264),
                x264: scrub_abr_enc(&self.adaptive_bitrate.x264),
            },
            audio_only: AudioOnlyDiagnostics {
                ready: self.audio_only.ready,
                requires_wayland_portal: self.audio_only.requires_wayland_portal,
                audio_monitor_available: self.audio_only.audio_monitor_available,
                pipewire_daemon_reachable: self.audio_only.pipewire_daemon_reachable,
                pipewire_audio_sink_count: self.audio_only.pipewire_audio_sink_count,
                pipewire_monitor_port_count: self.audio_only.pipewire_monitor_port_count,
                pipewire_active_playback_streams: self.audio_only.pipewire_active_playback_streams,
                pulseaudio_socket_present: self.audio_only.pulseaudio_socket_present,
                pulseaudio_monitor_source_count: self.audio_only.pulseaudio_monitor_source_count,
                speaker_discovery: SpeakerDiscoveryDiagnostics {
                    avahi_dbus_available: self.audio_only.speaker_discovery.avahi_dbus_available,
                    mdns_udp_5353_bindable: self
                        .audio_only
                        .speaker_discovery
                        .mdns_udp_5353_bindable,
                    display_service_ready: self.audio_only.speaker_discovery.display_service_ready,
                    raop_service_ready: self.audio_only.speaker_discovery.raop_service_ready,
                    available_transports: scrub_vec(
                        &self.audio_only.speaker_discovery.available_transports,
                    ),
                    summary: scrub(&self.audio_only.speaker_discovery.summary),
                },
                summary: scrub(&self.audio_only.summary),
            },
            nvenc: NvencProbeInfo {
                available: self.nvenc.available,
                driver_api_version: scrub_opt(&self.nvenc.driver_api_version),
                dynamic_bitrate_ready: self.nvenc.dynamic_bitrate_ready,
                detail: scrub(&self.nvenc.detail),
            },
            inhibit_portal: InhibitPortalDiagnostics {
                available: self.inhibit_portal.available,
                portal_version: self.inhibit_portal.portal_version,
                monitor_supported: self.inhibit_portal.monitor_supported,
                detail: scrub(&self.inhibit_portal.detail),
            },
            mpris: MprisDiagnostics {
                dbus_accessible: self.mpris.dbus_accessible,
                active_player_count: self.mpris.active_player_count,
                playing_player_count: self.mpris.playing_player_count,
                artwork_policy: scrub(&self.mpris.artwork_policy),
                detail: scrub(&self.mpris.detail),
            },
            security_posture: SecurityPostureDiagnostics {
                process_hardening: ProcessHardeningReport {
                    dumpable_disabled: self.security_posture.process_hardening.dumpable_disabled,
                    core_dumps_disabled: self
                        .security_posture
                        .process_hardening
                        .core_dumps_disabled,
                    skipped_by_env: self.security_posture.process_hardening.skipped_by_env,
                    prctl_error: scrub_opt(&self.security_posture.process_hardening.prctl_error),
                    rlimit_error: scrub_opt(&self.security_posture.process_hardening.rlimit_error),
                },
                credential_vault_present: self.security_posture.credential_vault_present,
                credential_vault_mode: scrub_opt(&self.security_posture.credential_vault_mode),
                credential_vault_mode_0600: self.security_posture.credential_vault_mode_0600,
                credential_vault_is_symlink: self.security_posture.credential_vault_is_symlink,
                settings_present: self.security_posture.settings_present,
                settings_mode: scrub_opt(&self.security_posture.settings_mode),
                settings_mode_0600: self.security_posture.settings_mode_0600,
                summary: scrub(&self.security_posture.summary),
            },
        }
    }

    /// Renders a clean, copy-pasteable, privacy-redacted plain-text diagnostic bundle.
    pub fn render_bundle_text(&self) -> String {
        let home = env::var("HOME").ok();
        let user = env::var("USER").ok();
        let hostname = fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        self.render_bundle_text_with_context(home.as_deref(), user.as_deref(), hostname.as_deref())
    }

    /// Renders a deterministic privacy-redacted plain-text diagnostic bundle using injected
    /// `home`, `user`, and `hostname` context.
    pub fn render_bundle_text_with_context(
        &self,
        home: Option<&str>,
        user: Option<&str>,
        hostname: Option<&str>,
    ) -> String {
        let mut out = String::new();
        out.push_str("=== ThrowBeam Diagnostic Report (Privacy-Redacted) ===\n");
        out.push_str(&format!("ThrowBeam Version : v{}\n", self.crate_version));
        out.push_str(&format!("Rust Toolchain    : {}\n", self.rustc_version));
        out.push_str(&format!("OS                : {}\n", self.os_pretty_name));
        out.push_str(&format!("Kernel            : {}\n", self.kernel_release));
        out.push_str("\n[Session & D-Bus Environment]\n");
        out.push_str(&format!(
            "  XDG_SESSION_TYPE      : {}\n",
            self.env_health.xdg_session_type
        ));
        out.push_str(&format!(
            "  WAYLAND_DISPLAY       : {}\n",
            if self.env_health.wayland_display_set {
                "set"
            } else {
                "unset"
            }
        ));
        out.push_str(&format!(
            "  Snap Environment      : {}\n",
            self.env_health.running_in_snap
        ));
        out.push_str(&format!(
            "  XDG_RUNTIME_DIR       : {}\n",
            if self.env_health.xdg_runtime_dir_valid {
                "valid"
            } else {
                "invalid/unset"
            }
        ));
        out.push_str(&format!(
            "  Session D-Bus         : set={}, reachable={}\n",
            self.env_health.dbus_session_bus_set, self.env_health.dbus_session_bus_reachable
        ));
        out.push_str(&format!(
            "  StatusNotifierWatcher : {}\n",
            if self.status_notifier_watcher_available {
                "available (tray mode)"
            } else {
                "absent (fallback window mode)"
            }
        ));

        out.push_str("\n[PipeWire]\n");
        out.push_str(&format!(
            "  libpipewire runtime   : {} (headers {})\n",
            self.pipewire.library_version, self.pipewire.headers_version
        ));
        out.push_str(&format!(
            "  pipewire-0 socket     : {}\n",
            if self.pipewire.daemon_socket_present {
                "present"
            } else {
                "absent"
            }
        ));

        out.push_str("\n[Video Encoders]\n");
        out.push_str(&format!(
            "  DRM Render Nodes      : {}\n",
            if self.dri_render_nodes.is_empty() {
                "none".to_string()
            } else {
                self.dri_render_nodes.join(", ")
            }
        ));
        out.push_str(&format!(
            "  VA-API Available      : {}\n",
            self.vaapi.available
        ));
        if let Some(node) = &self.vaapi.render_node {
            out.push_str(&format!("  VA-API Node           : {node}\n"));
        }
        if let Some(ver) = &self.vaapi.va_version {
            out.push_str(&format!("  VA-API Version        : {ver}\n"));
        }
        if let Some(vendor) = &self.vaapi.driver_vendor {
            out.push_str(&format!("  VA-API Driver         : {vendor}\n"));
        }
        out.push_str(&format!(
            "  VA-API VPP            : {}\n",
            self.vaapi.vpp_supported
        ));
        out.push_str(&format!(
            "  VA-API H.264 Profiles : {}\n",
            if self.vaapi.h264_profiles.is_empty() {
                "none".to_string()
            } else {
                self.vaapi.h264_profiles.join(", ")
            }
        ));
        out.push_str(&format!(
            "  VA-API Entrypoints    : {}\n",
            if self.vaapi.h264_entrypoints.is_empty() {
                "none".to_string()
            } else {
                self.vaapi.h264_entrypoints.join(", ")
            }
        ));
        out.push_str(&format!(
            "  VA-API Rate Control   : {}\n",
            if self.vaapi.rate_control_modes.is_empty() {
                "none".to_string()
            } else {
                self.vaapi.rate_control_modes.join(", ")
            }
        ));
        if let Some(err) = &self.vaapi.error {
            out.push_str(&format!("  VA-API Note           : {err}\n"));
        }
        let nvenc_ver = self
            .nvenc
            .driver_api_version
            .as_deref()
            .map(|v| format!(" (API {v})"))
            .unwrap_or_default();
        out.push_str(&format!(
            "  NVENC (experimental)  : {}{} [ABR={}]\n",
            self.nvenc.available, nvenc_ver, self.nvenc.dynamic_bitrate_ready
        ));
        if !self.nvenc.detail.is_empty() {
            out.push_str(&format!(
                "  NVENC Detail          : {}\n",
                self.nvenc.detail
            ));
        }
        out.push_str(&format!(
            "  OpenH264 Fallback     : {}{}\n",
            self.openh264.available,
            self.openh264
                .library_name
                .as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        ));
        let x264_detail = match (self.x264.library_name.as_deref(), self.x264.api_build) {
            (Some(lib), Some(build)) => format!(" ({lib}, build {build})"),
            (Some(lib), None) => format!(" ({lib})"),
            _ => String::new(),
        };
        out.push_str(&format!(
            "  libx264 Fallback      : {}{}\n",
            self.x264.available, x264_detail
        ));

        out.push_str("\n[Wireless & Persisted State]\n");
        if self.wifi.has_wifi {
            out.push_str(&format!(
                "  Wi-Fi Link            : RSSI={} dBm, quality={}/70 (recommended: {})\n",
                self.wifi.signal_dbm, self.wifi.link_quality, self.wifi.recommended_resolution
            ));
        } else {
            out.push_str("  Wi-Fi Link            : none/wired (recommended: 1080p)\n");
        }
        out.push_str(&format!(
            "  Credential Vault      : {}\n",
            if self.state_presence.credential_vault_present {
                "present (contents redacted)"
            } else {
                "absent"
            }
        ));
        out.push_str(&format!(
            "  Portal Restore Tokens : monitor={}, window={}, virtual={}\n",
            self.state_presence.monitor_restore_token_present,
            self.state_presence.window_restore_token_present,
            self.state_presence.virtual_restore_token_present
        ));

        out.push_str("\n[Timing Protocol (PTP / NTP)]\n");
        out.push_str(&format!(
            "  PTP UDP 319 (Event)   : {}\n",
            self.timing.ptp_event_port_319.as_str()
        ));
        out.push_str(&format!(
            "  PTP UDP 320 (General) : {}\n",
            self.timing.ptp_general_port_320.as_str()
        ));
        out.push_str(&format!(
            "  PTP Ports Available   : {}\n",
            self.timing.ptp_ports_available
        ));
        if let Some(start) = self.timing.unprivileged_port_start {
            out.push_str(&format!("  Unpriv. Port Start    : {start}\n"));
        }
        out.push_str(&format!(
            "  Configured Preference : {}\n",
            self.timing.configured_preference
        ));
        out.push_str(&format!(
            "  Effective Timing Mode : {} (ntp_fallback_active={})\n",
            self.timing.effective_mode, self.timing.ntp_fallback_active
        ));
        out.push_str(&format!(
            "  Timing Note           : {}\n",
            self.timing.summary
        ));

        out.push_str("\n[Adaptive Bitrate (ABR) Readiness]\n");
        out.push_str(&format!(
            "  ABR Ready             : {} (preferred: {})\n",
            self.adaptive_bitrate.any_encoder_ready,
            self.adaptive_bitrate
                .preferred_ready_backend
                .as_deref()
                .unwrap_or("none")
        ));
        let format_abr_line = |enc: &EncoderAbrReadiness| {
            if enc.dynamic_bitrate_ready {
                format!("{} [{}]", enc.detail, enc.mechanism)
            } else {
                format!("unavailable ({}) [{}]", enc.detail, enc.mechanism)
            }
        };
        out.push_str(&format!(
            "  VA-API Dynamic BRC    : {}\n",
            format_abr_line(&self.adaptive_bitrate.vaapi)
        ));
        out.push_str(&format!(
            "  OpenH264 Dynamic BRC  : {}\n",
            format_abr_line(&self.adaptive_bitrate.openh264)
        ));
        out.push_str(&format!(
            "  libx264 Dynamic BRC   : {}\n",
            format_abr_line(&self.adaptive_bitrate.x264)
        ));

        out.push_str("\n[Audio-Only & Speaker Discovery]\n");
        out.push_str(&format!(
            "  Audio-Only Ready      : {} (Wayland ScreenCast portal required={})\n",
            self.audio_only.ready, self.audio_only.requires_wayland_portal
        ));
        out.push_str(&format!(
            "  Audio Monitor         : {} (PipeWire reachable={}, sinks={}, monitor_ports={}, active_streams={}; PulseAudio socket={}, monitors={})\n",
            if self.audio_only.audio_monitor_available {
                "available"
            } else {
                "unavailable"
            },
            self.audio_only.pipewire_daemon_reachable,
            self.audio_only.pipewire_audio_sink_count,
            self.audio_only.pipewire_monitor_port_count,
            self.audio_only.pipewire_active_playback_streams,
            if self.audio_only.pulseaudio_socket_present {
                "present"
            } else {
                "absent"
            },
            self.audio_only.pulseaudio_monitor_source_count
        ));
        out.push_str(&format!(
            "  Avahi D-Bus           : {}\n",
            if self.audio_only.speaker_discovery.avahi_dbus_available {
                "available (org.freedesktop.Avahi)"
            } else {
                "unavailable"
            }
        ));
        out.push_str(&format!(
            "  mDNS UDP 5353         : {}\n",
            if self.audio_only.speaker_discovery.mdns_udp_5353_bindable {
                "bindable (shared SO_REUSEADDR)"
            } else {
                "unavailable"
            }
        ));
        out.push_str(&format!(
            "  Speaker Discovery     : primary-display={}, _raop._tcp={} (transports: {})\n",
            if self.audio_only.speaker_discovery.display_service_ready {
                "ready"
            } else {
                "unavailable"
            },
            if self.audio_only.speaker_discovery.raop_service_ready {
                "ready"
            } else {
                "unavailable"
            },
            if self
                .audio_only
                .speaker_discovery
                .available_transports
                .is_empty()
            {
                "none".to_string()
            } else {
                self.audio_only
                    .speaker_discovery
                    .available_transports
                    .join(", ")
            }
        ));
        out.push_str(&format!(
            "  Discovery Note        : {}\n",
            self.audio_only.speaker_discovery.summary
        ));
        out.push_str(&format!(
            "  Audio-Only Note       : {}\n",
            self.audio_only.summary
        ));

        out.push_str("\n[Session Guard & Now Playing (Inhibit Portal / MPRIS)]\n");
        out.push_str(&format!(
            "  Inhibit Portal        : available={}, version={}, monitor_supported={}\n",
            self.inhibit_portal.available,
            self.inhibit_portal
                .portal_version
                .map(|v| format!("v{v}"))
                .unwrap_or_else(|| "none".to_string()),
            self.inhibit_portal.monitor_supported
        ));
        if !self.inhibit_portal.detail.is_empty() {
            out.push_str(&format!(
                "  Inhibit Portal Note   : {}\n",
                self.inhibit_portal.detail
            ));
        }
        out.push_str(&format!(
            "  MPRIS2 Watcher        : dbus_accessible={}, players={}, playing={}\n",
            self.mpris.dbus_accessible,
            self.mpris.active_player_count,
            self.mpris.playing_player_count
        ));
        if !self.mpris.artwork_policy.is_empty() {
            out.push_str(&format!(
                "  MPRIS Artwork Policy  : {}\n",
                self.mpris.artwork_policy
            ));
        }
        if !self.mpris.detail.is_empty() {
            out.push_str(&format!(
                "  MPRIS Note            : {}\n",
                self.mpris.detail
            ));
        }

        out.push_str("\n[Security Posture]\n");
        let rlimit_status = if self.security_posture.process_hardening.core_dumps_disabled {
            "RLIMIT_CORE=0"
        } else {
            "RLIMIT_CORE!=0"
        };
        let portal_compat = if self.security_posture.process_hardening.dumpable_disabled {
            "PR_SET_DUMPABLE=0 (breaks xdg-desktop-portal)"
        } else {
            "xdg-desktop-portal compatible"
        };
        out.push_str(&format!(
            "  Core Dumps Disabled   : {} ({}, env_override={}, {})\n",
            self.security_posture.process_hardening.core_dumps_disabled,
            rlimit_status,
            self.security_posture.process_hardening.skipped_by_env,
            portal_compat
        ));
        out.push_str(&format!(
            "  Credential Vault Mode : {} (strict_0600={}, symlink={})\n",
            self.security_posture
                .credential_vault_mode
                .as_deref()
                .unwrap_or("absent"),
            self.security_posture.credential_vault_mode_0600,
            self.security_posture.credential_vault_is_symlink
        ));
        out.push_str(&format!(
            "  Settings File Mode    : {} (strict_0600={})\n",
            self.security_posture
                .settings_mode
                .as_deref()
                .unwrap_or("absent"),
            self.security_posture.settings_mode_0600
        ));
        if !self.security_posture.summary.is_empty() {
            out.push_str(&format!(
                "  Security Posture Note : {}\n",
                self.security_posture.summary
            ));
        }

        scrub_sensitive_text_with_context(&out, home, user, hostname)
    }
}

fn query_pipewire_library_version() -> String {
    // SAFETY: `pw_get_library_version` returns either NULL or a static, NUL-terminated C string
    // owned by `libpipewire` for the lifetime of the process; we check for NULL before reading.
    unsafe {
        let ptr = pipewire::sys::pw_get_library_version();
        if ptr.is_null() {
            "unknown".to_string()
        } else {
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }
}

fn read_os_pretty_name() -> String {
    if let Ok(contents) = fs::read_to_string("/etc/os-release") {
        for line in contents.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                return rest.trim().trim_matches('"').to_string();
            }
        }
    }
    "Linux".to_string()
}

/// Automatically scrubs PII, network identifiers, and secrets from diagnostic text:
/// - `$HOME`, `$USER`, and system hostname (`/etc/hostname`), case-insensitively for user/host
/// - Wi-Fi SSIDs & BSSIDs
/// - MAC addresses (`XX:XX:XX:XX:XX:XX`, `XX-XX-XX-XX-XX-XX`, and BlueZ `XX_XX_XX_XX_XX_XX`)
/// - Private/CGNAT IPv4 LAN addresses (`10.x`, `172.16-31.x`, `192.168.x`, `169.254.x`, `100.64.0.0/10`)
/// - IPv6 link-local (`fe80::*`) and ULA (`fc00::/7`, including `fd00::/8`)
/// - `.local` mDNS hostnames (including `.local:port`, URL-embedded, and colon-prefixed forms)
/// - Wireless receiver `deviceID`, `pi`, and `psi` identifiers
/// - `portal_restore_token` values and `Ed25519` private/public hex keys
pub fn scrub_sensitive_text(input: &str) -> String {
    let home = env::var("HOME").ok();
    let user = env::var("USER").ok();
    let hostname = fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    scrub_sensitive_text_with_context(input, home.as_deref(), user.as_deref(), hostname.as_deref())
}

/// Deterministic context-injected redactor used by [`scrub_sensitive_text`] and unit tests.
///
/// Redacts the supplied `home`, `user`, and `hostname` along with RFC 1918/link-local IPv4
/// addresses (`10.x`, `172.16-31.x`, `192.168.x`, `169.254.x`), link-local/ULA IPv6 addresses,
/// MAC addresses, `.local` mDNS hostnames, and key/token fields while leaving safe diagnostics
/// such as `127.0.0.1` and video profiles intact.
///
/// # Examples
///
/// ```rust
/// use throwbeam_linux::scrub_sensitive_text_with_context;
///
/// let raw = "\
/// User alice on studio-host (/home/alice/.config/throwbeam)
/// Receiver studio-box.local at 192.168.1.42:7000 (MAC 02:AA:BB:CC:DD:EE)
/// Loopback probe: 127.0.0.1:7000";
///
/// let scrubbed = scrub_sensitive_text_with_context(
///     raw,
///     Some("/home/alice"),
///     Some("alice"),
///     Some("studio-host"),
/// );
///
/// assert!(!scrubbed.contains("/home/alice"));
/// assert!(!scrubbed.contains("alice"));
/// assert!(!scrubbed.contains("studio-host"));
/// assert!(!scrubbed.contains("studio-box.local"));
/// assert!(!scrubbed.contains("192.168.1.42"));
/// assert!(!scrubbed.contains("02:AA:BB:CC:DD:EE"));
/// assert!(scrubbed.contains("<REDACTED_HOME>"));
/// assert!(scrubbed.contains("<REDACTED_USER>"));
/// assert!(scrubbed.contains("<REDACTED_HOST>"));
/// assert!(scrubbed.contains("<REDACTED_MDNS_HOST>"));
/// assert!(scrubbed.contains("<REDACTED_LAN_IP>"));
/// assert!(scrubbed.contains("<REDACTED_MAC>"));
/// assert!(scrubbed.contains("127.0.0.1:7000"));
/// ```
pub fn scrub_sensitive_text_with_context(
    input: &str,
    home: Option<&str>,
    user: Option<&str>,
    hostname: Option<&str>,
) -> String {
    let mut text = input.to_string();

    // 1. Replace exact $HOME path first (longest match before $USER)
    if let Some(h) = home.map(str::trim).filter(|s| s.len() >= 2) {
        text = text.replace(h, "<REDACTED_HOME>");
    }

    // 2. Redact sensitive key=value / JSON fields line by line
    let sensitive_keys = [
        ("portal_restore_token", "<REDACTED_PORTAL_TOKEN>"),
        ("restore_token", "<REDACTED_PORTAL_TOKEN>"),
        ("client_ltsk_hex", "<REDACTED_ED25519_KEY>"),
        ("client_ltpk_hex", "<REDACTED_ED25519_KEY>"),
        ("device_ltpk_hex", "<REDACTED_ED25519_KEY>"),
        ("ed25519_private_key", "<REDACTED_ED25519_KEY>"),
        ("ed25519_key", "<REDACTED_ED25519_KEY>"),
        ("deviceID", "<REDACTED_DEVICE_ID>"),
        ("deviceid", "<REDACTED_DEVICE_ID>"),
        ("device_id", "<REDACTED_DEVICE_ID>"),
        ("bssid", "<REDACTED_BSSID>"),
        ("BSSID", "<REDACTED_BSSID>"),
        ("ssid", "<REDACTED_SSID>"),
        ("SSID", "<REDACTED_SSID>"),
        ("essid", "<REDACTED_SSID>"),
        ("ESSID", "<REDACTED_SSID>"),
        ("psi", "<REDACTED_RECEIVER_PSI>"),
        ("pi", "<REDACTED_RECEIVER_PI>"),
        ("xesam:title", "<REDACTED_MEDIA_META>"),
        ("xesam:artist", "<REDACTED_MEDIA_META>"),
        ("xesam:album", "<REDACTED_MEDIA_META>"),
        ("mpris:artUrl", "<REDACTED_ART_URL>"),
        ("artUrl", "<REDACTED_ART_URL>"),
        ("art_url", "<REDACTED_ART_URL>"),
        ("now_playing_title", "<REDACTED_MEDIA_META>"),
        ("now_playing_artist", "<REDACTED_MEDIA_META>"),
        ("now_playing_album", "<REDACTED_MEDIA_META>"),
    ];

    for (key, placeholder) in sensitive_keys {
        text = redact_key_value_field(&text, key, placeholder);
    }

    // 3. Token-level scrubbing for MACs, private IPv4s, IPv6 link-local/ULA, .local mDNS hostnames,
    //    standalone 64-hex-char Ed25519 keys, and $USER / hostname identifiers
    let mut out = String::with_capacity(text.len());
    for (line_idx, line) in text.split('\n').enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        out.push_str(&scrub_line_tokens(line, user, hostname));
    }

    out
}

fn redact_key_value_field(input: &str, key: &str, replacement: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let key_bytes = key.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let matches_key = i + key_bytes.len() <= bytes.len()
            && &bytes[i..i + key_bytes.len()] == key_bytes
            && (i == 0 || !is_ident_char(bytes[i - 1]));

        if matches_key {
            let mut j = i + key_bytes.len();
            // Optional closing quote in JSON `"key": "val"`
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
            }
            // Skip spaces before separator
            let mut sep = j;
            while sep < bytes.len() && bytes[sep] == b' ' {
                sep += 1;
            }
            if sep < bytes.len() && (bytes[sep] == b'=' || bytes[sep] == b':') {
                sep += 1;
                while sep < bytes.len() && bytes[sep] == b' ' {
                    sep += 1;
                }
                result.push_str(&input[i..sep]);
                if sep < bytes.len() && bytes[sep] == b'"' {
                    result.push('"');
                    result.push_str(replacement);
                    // Skip until closing quote or end of line
                    let mut k = sep + 1;
                    while k < bytes.len() && bytes[k] != b'"' && bytes[k] != b'\n' {
                        k += 1;
                    }
                    if k < bytes.len() && bytes[k] == b'"' {
                        result.push('"');
                        k += 1;
                    }
                    i = k;
                    continue;
                } else {
                    result.push_str(replacement);
                    let mut k = sep;
                    while k < bytes.len()
                        && !bytes[k].is_ascii_whitespace()
                        && bytes[k] != b','
                        && bytes[k] != b';'
                        && bytes[k] != b')'
                        && bytes[k] != b']'
                        && bytes[k] != b'}'
                    {
                        k += 1;
                    }
                    i = k;
                    continue;
                }
            }
        }

        // Advance one UTF-8 character safely
        if let Some(ch) = input[i..].chars().next() {
            result.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    result
}

fn scrub_line_tokens(line: &str, user: Option<&str>, hostname: Option<&str>) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.char_indices().peekable();

    while let Some(&(start, ch)) = chars.peek() {
        if is_token_delim(ch) {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = start;
        while let Some(&(idx, c)) = chars.peek() {
            if is_token_delim(c) {
                break;
            }
            end = idx + c.len_utf8();
            chars.next();
        }
        let token = &line[start..end];
        out.push_str(&scrub_single_token(token, user, hostname));
    }
    out
}

fn is_redacted_placeholder(s: &str) -> bool {
    s.starts_with("<REDACTED_") && s.ends_with('>') && !s[1..s.len() - 1].contains(['<', '>'])
}

fn is_subtoken_delim(c: char) -> bool {
    matches!(c, '/' | '?' | '&' | '#' | '@')
}

fn is_valid_ipv6_token(s: &str) -> bool {
    let without_port = strip_bracketed_port_suffix(s);
    let without_zone = without_port.split('%').next().unwrap_or(without_port);
    without_zone.contains(':') && without_zone.parse::<std::net::Ipv6Addr>().is_ok()
}

fn is_colon_prefix_label(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn scrub_delimited_subtokens(
    stem: &str,
    user: Option<&str>,
    hostname: Option<&str>,
) -> Option<String> {
    if !stem.chars().any(is_subtoken_delim) {
        return None;
    }
    let mut out = String::with_capacity(stem.len());
    let mut chars = stem.char_indices().peekable();
    while let Some(&(start, ch)) = chars.peek() {
        if is_subtoken_delim(ch) {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = start;
        while let Some(&(idx, c)) = chars.peek() {
            if is_subtoken_delim(c) {
                break;
            }
            end = idx + c.len_utf8();
            chars.next();
        }
        out.push_str(&scrub_single_token(&stem[start..end], user, hostname));
    }
    Some(out)
}

fn scrub_colon_prefixed_token(
    stem: &str,
    user: Option<&str>,
    hostname: Option<&str>,
) -> Option<String> {
    if is_valid_ipv6_token(stem) {
        return None;
    }
    let (prefix, rest) = stem.split_once(':')?;
    if rest.is_empty() {
        return None;
    }
    if prefix.is_empty() {
        // Leading `:` (e.g., remainder after `<REDACTED_HOME>:192.168.1.50`), never `::...` IPv6.
        if rest.starts_with(':') {
            return None;
        }
        return Some(format!(":{}", scrub_single_token(rest, user, hostname)));
    }
    if !is_colon_prefix_label(prefix) {
        return None;
    }
    let scrubbed_prefix = scrub_single_token(prefix, user, hostname);
    let scrubbed_rest = scrub_single_token(rest, user, hostname);
    Some(format!("{scrubbed_prefix}:{scrubbed_rest}"))
}

fn scrub_embedded_macs(s: &str) -> String {
    if s.len() < 17 {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut matched_any = false;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"<REDACTED_") {
            if let Some(rel_end) = bytes[i..].iter().position(|&b| b == b'>') {
                out.push_str(&s[i..=i + rel_end]);
                i += rel_end + 1;
                continue;
            }
        }
        if i + 17 <= bytes.len() && s.is_char_boundary(i + 17) {
            let candidate = &s[i..i + 17];
            if is_mac_address(candidate) {
                let sep = bytes[i + 2];
                let left_ok = i == 0
                    || (!bytes[i - 1].is_ascii_hexdigit() && (sep == b'_' || bytes[i - 1] != sep));
                let right_ok = i + 17 == bytes.len()
                    || (!bytes[i + 17].is_ascii_hexdigit()
                        && (sep == b'_' || bytes[i + 17] != sep));
                if left_ok && right_ok {
                    out.push_str("<REDACTED_MAC>");
                    i += 17;
                    matched_any = true;
                    continue;
                }
            }
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if matched_any {
        out
    } else {
        s.to_string()
    }
}

fn scrub_identifiers_and_embedded_macs(
    core: &str,
    user: Option<&str>,
    hostname: Option<&str>,
) -> String {
    let mut s = scrub_embedded_macs(core);
    let user_clean = user.map(str::trim).filter(|u| u.len() >= 2);
    let host_clean = hostname.map(str::trim).filter(|h| h.len() >= 2);

    // Match the longer identifier first so e.g. `alice-laptop` scrubs to `<REDACTED_HOST>`
    // rather than `<REDACTED_USER>-laptop`.
    match (user_clean, host_clean) {
        (Some(u), Some(h)) if h.len() >= u.len() => {
            s = replace_identifier_token(&s, h, "<REDACTED_HOST>");
            s = replace_identifier_token(&s, u, "<REDACTED_USER>");
        }
        (Some(u), Some(h)) => {
            s = replace_identifier_token(&s, u, "<REDACTED_USER>");
            s = replace_identifier_token(&s, h, "<REDACTED_HOST>");
        }
        (Some(u), None) => {
            s = replace_identifier_token(&s, u, "<REDACTED_USER>");
        }
        (None, Some(h)) => {
            s = replace_identifier_token(&s, h, "<REDACTED_HOST>");
        }
        (None, None) => {}
    }
    s
}

fn scrub_single_token(token: &str, user: Option<&str>, hostname: Option<&str>) -> String {
    // Preserve our own placeholders verbatim
    if is_redacted_placeholder(token) {
        return token.to_string();
    }

    // If a token embeds one or more `<REDACTED_...>` placeholders alongside surrounding text
    // (such as `<REDACTED_HOME>/.config` or `rtsp://192.168.1.50:7000<REDACTED_HOME>`), scrub the
    // surrounding segments independently while preserving every placeholder verbatim.
    if token.contains("<REDACTED_") {
        let mut out = String::with_capacity(token.len());
        let mut rest = token;
        let mut split_any = false;
        while let Some(pos) = rest.find("<REDACTED_") {
            let after_open = &rest[pos..];
            let Some(rel_close) = after_open.find('>') else {
                break;
            };
            split_any = true;
            if pos > 0 {
                out.push_str(&scrub_single_token(&rest[..pos], user, hostname));
            }
            out.push_str(&after_open[..=rel_close]);
            rest = &after_open[rel_close + 1..];
        }
        if split_any {
            if !rest.is_empty() {
                out.push_str(&scrub_single_token(rest, user, hostname));
            }
            return out;
        }
    }

    // Separate leading/trailing punctuation (`'`, `[`, `]`, `<`, `>`, `\`)
    let lead_len = token
        .bytes()
        .take_while(|b| matches!(b, b'\'' | b'[' | b'<'))
        .count();
    let tail_len = token[lead_len..]
        .bytes()
        .rev()
        .take_while(|b| matches!(b, b'\'' | b']' | b'>' | b'\\'))
        .count();

    let lead = &token[..lead_len];
    let core_end = token.len().saturating_sub(tail_len);
    let core = &token[lead_len..core_end];
    let tail = &token[core_end..];

    let (stem, trailing_dot) = if is_mdns_local_hostname(core) {
        (core, "")
    } else if let Some(stripped) = core.strip_suffix('.') {
        (stripped, ".")
    } else {
        (core, "")
    };

    let replaced = if is_file_uri(stem) {
        format!("<REDACTED_LOCAL_FILE_URI>{trailing_dot}")
    } else if is_mdns_local_hostname(stem) {
        format!("<REDACTED_MDNS_HOST>{trailing_dot}")
    } else if is_mac_address(stem) {
        format!("<REDACTED_MAC>{trailing_dot}")
    } else if is_private_ipv4_or_hostport(stem) {
        format!("<REDACTED_LAN_IP>{trailing_dot}")
    } else if is_ipv6_link_local_or_ula(stem) {
        if has_bracketed_port_suffix(stem) {
            format!("<REDACTED_IPV6_LOCAL>]{trailing_dot}")
        } else {
            format!("<REDACTED_IPV6_LOCAL>{trailing_dot}")
        }
    } else if is_hex_secret_64(stem) {
        format!("<REDACTED_HEX_KEY>{trailing_dot}")
    } else if let Some(sub_scrubbed) = scrub_delimited_subtokens(stem, user, hostname) {
        format!("{sub_scrubbed}{trailing_dot}")
    } else if let Some(colon_scrubbed) = scrub_colon_prefixed_token(stem, user, hostname) {
        format!("{colon_scrubbed}{trailing_dot}")
    } else {
        scrub_identifiers_and_embedded_macs(core, user, hostname)
    };

    format!("{lead}{replaced}{tail}")
}

fn replace_identifier_token(core: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return core.to_string();
    }
    if core.eq_ignore_ascii_case(needle) {
        return replacement.to_string();
    }
    // Also catch `/home/<user>/...`, `<user>@<host>`, or case-mismatched `STUDIO-HOST`
    let bytes = core.as_bytes();
    let nb = needle.as_bytes();
    if nb.len() > bytes.len() {
        return core.to_string();
    }
    let mut out = String::with_capacity(core.len());
    let mut i = 0;
    let mut matched_any = false;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"<REDACTED_") {
            if let Some(rel_end) = bytes[i..].iter().position(|&b| b == b'>') {
                out.push_str(&core[i..=i + rel_end]);
                i += rel_end + 1;
                continue;
            }
        }
        if i + nb.len() <= bytes.len() && bytes[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let right_ok =
                i + nb.len() == bytes.len() || !bytes[i + nb.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                out.push_str(replacement);
                i += nb.len();
                matched_any = true;
                continue;
            }
        }
        if let Some(ch) = core[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    if matched_any {
        out
    } else {
        core.to_string()
    }
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_token_delim(c: char) -> bool {
    c.is_ascii_whitespace() || matches!(c, '=' | '"' | ',' | ';' | '{' | '}' | '(' | ')')
}

fn is_mac_address(s: &str) -> bool {
    if s.len() != 17 {
        return false;
    }
    let sep = s.as_bytes()[2];
    if sep != b':' && sep != b'-' && sep != b'_' {
        return false;
    }
    let mut parts = s.split(sep as char);
    let mut count = 0;
    for part in &mut parts {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        count += 1;
    }
    count == 6
}

fn is_private_ipv4_addr(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10
        || (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 169 && b == 254)
        || (a == 100 && (64..=127).contains(&b))
}

fn is_private_ipv4_or_hostport(s: &str) -> bool {
    let ip_part = match s.split_once(':') {
        Some((ip, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => ip,
        _ => s,
    };
    let Ok(ip) = ip_part.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    is_private_ipv4_addr(ip)
}

fn strip_bracketed_port_suffix(s: &str) -> &str {
    match s.rsplit_once("]:") {
        Some((addr, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => addr,
        _ => s,
    }
}

fn has_bracketed_port_suffix(s: &str) -> bool {
    strip_bracketed_port_suffix(s).len() < s.len()
}

fn is_ipv6_link_local_or_ula(s: &str) -> bool {
    // Strip optional trailing `]:port` (leading `[` stripped earlier) and optional zone ID (`%wlan0`).
    let without_port = strip_bracketed_port_suffix(s);
    let without_zone = without_port.split('%').next().unwrap_or(without_port);
    if !without_zone.contains(':') {
        return false;
    }
    // Check standard IPv6 parsing first (including IPv4-mapped RFC 1918/link-local addresses).
    if let Ok(ip) = without_zone.parse::<std::net::Ipv6Addr>() {
        if let Some(mapped_v4) = ip.to_ipv4_mapped() {
            return is_private_ipv4_addr(mapped_v4);
        }
        let seg0 = ip.segments()[0];
        let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
        let is_ula = (seg0 & 0xFE00) == 0xFC00; // covers fc00::/7 including fd00::/8
        return is_link_local || is_ula;
    }
    // Also catch bracketless prefix strings like `fe80::1:2:3` or `fd12:3456::1`
    let lower = without_zone.to_ascii_lowercase();
    (lower.starts_with("fe80:") || lower.starts_with("fd") || lower.starts_with("fc"))
        && lower.contains("::")
        && lower
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
}

fn split_optional_port(s: &str) -> (&str, Option<&str>) {
    match s.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, Some(port))
        }
        _ => (s, None),
    }
}

fn is_mdns_local_hostname(s: &str) -> bool {
    let (host, _port) = split_optional_port(s);
    let trimmed = host.trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    if let Some(prefix) = lower.strip_suffix(".local") {
        return !prefix.is_empty()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    }
    false
}

fn is_file_uri(s: &str) -> bool {
    s.len() > 7 && s.as_bytes()[..7].eq_ignore_ascii_case(b"file://")
}

fn is_hex_secret_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrub_sensitive_text_redacts_all_pii_and_network_identifiers() {
        let sample = "\
User: alice on test-host (home=/home/alice/.config/throwbeam/credentials.json)
LAN Receiver: Living-Room.local at 192.168.1.50:7000 and 10.0.4.12 and 172.16.8.4
IPv6: fe80::1a2b:3c4d:5e6f:7a8b%wlp2s0 and fd12:3456:789a::42
MAC: AA:BB:CC:DD:EE:01
Wi-Fi: SSID=\"MyHomeWiFi\" BSSID=AA:BB:CC:DD:EE:FF
Receiver: deviceID=AA:BB:CC:DD:EE:01 pi=11111111-2222-3333-4444-555555555555 psi=00000000-1111-2222-3333-444444444444
Token: portal_restore_token=rest-tok-super-secret-999
Key: \"client_ltsk_hex\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"
RawHex: fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
Safe: 127.0.0.1:7000 and 1920x1080@60 VAEntrypointEncSliceLP";

        let scrubbed = scrub_sensitive_text_with_context(
            sample,
            Some("/home/alice"),
            Some("alice"),
            Some("test-host"),
        );

        // Must NOT leak any sensitive strings
        for forbidden in [
            "alice",
            "/home/alice",
            "test-host",
            "Living-Room.local",
            "192.168.1.50",
            "10.0.4.12",
            "172.16.8.4",
            "fe80::1a2b",
            "fd12:3456",
            "AA:BB:CC:DD:EE:01",
            "MyHomeWiFi",
            "AA:BB:CC:DD:EE:FF",
            "11111111-2222-3333-4444-555555555555",
            "00000000-1111-2222-3333-444444444444",
            "rest-tok-super-secret-999",
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
        ] {
            assert!(
                !scrubbed.contains(forbidden),
                "scrubbed output leaked '{forbidden}':\n{scrubbed}"
            );
        }

        // Must preserve safe diagnostics
        assert!(scrubbed.contains("127.0.0.1:7000"));
        assert!(scrubbed.contains("1920x1080@60"));
        assert!(scrubbed.contains("VAEntrypointEncSliceLP"));
        assert!(scrubbed.contains("<REDACTED_HOME>"));
        assert!(scrubbed.contains("<REDACTED_LAN_IP>"));
        assert!(scrubbed.contains("<REDACTED_IPV6_LOCAL>"));
        assert!(scrubbed.contains("<REDACTED_MDNS_HOST>"));
        assert!(scrubbed.contains("<REDACTED_RECEIVER_PI>"));
        assert!(scrubbed.contains("<REDACTED_RECEIVER_PSI>"));
        assert!(scrubbed.contains("<REDACTED_PORTAL_TOKEN>"));
        assert!(scrubbed.contains("<REDACTED_ED25519_KEY>"));
    }

    #[tokio::test]
    async fn test_collect_doctor_report_and_render_bundle() {
        let report = collect_doctor_report().await;
        assert_eq!(report.crate_version, env!("CARGO_PKG_VERSION"));
        assert!(!report.audio_only.requires_wayland_portal);
        let bundle = report.render_bundle_text();
        assert!(bundle.contains("ThrowBeam Diagnostic Report"));
        assert!(bundle.contains("ThrowBeam Version : v"));
        assert!(!bundle.to_ascii_lowercase().contains("airplay"));
        assert!(bundle.contains("VA-API Available"));
        assert!(bundle.contains("NVENC (experimental)"));
        assert!(bundle.contains("OpenH264 Fallback"));
        assert!(bundle.contains("libx264 Fallback"));
        assert!(bundle.contains("PipeWire"));
        assert!(bundle.contains("[Timing Protocol (PTP / NTP)]"));
        assert!(bundle.contains("PTP UDP 319 (Event)"));
        assert!(bundle.contains("PTP UDP 320 (General)"));
        assert!(bundle.contains("Effective Timing Mode"));
        assert!(bundle.contains("[Adaptive Bitrate (ABR) Readiness]"));
        assert!(bundle.contains("ABR Ready"));
        assert!(bundle.contains("VA-API Dynamic BRC"));
        assert!(bundle.contains("OpenH264 Dynamic BRC"));
        assert!(bundle.contains("libx264 Dynamic BRC"));
        assert!(bundle.contains("[Audio-Only & Speaker Discovery]"));
        assert!(bundle.contains("Audio-Only Ready"));
        assert!(bundle.contains("Wayland ScreenCast portal required=false"));
        assert!(bundle.contains("_raop._tcp"));
        assert!(bundle.contains("[Session Guard & Now Playing (Inhibit Portal / MPRIS)]"));
        assert!(bundle.contains("Inhibit Portal"));
        assert!(bundle.contains("MPRIS2 Watcher"));
        assert!(bundle.contains("[Security Posture]"));
        assert!(bundle.contains("Core Dumps Disabled"));
        assert!(bundle.contains("xdg-desktop-portal compatible"));
        assert!(!bundle.contains("Dumpable Disabled"));
        assert!(bundle.contains("Credential Vault Mode"));
    }

    #[test]
    fn test_classify_timing_diagnostics_ptp_available_and_ntp_fallbacks() {
        let default_diag = TimingDiagnostics::default();
        assert_eq!(default_diag.configured_preference, "ntp_with_ptp_fallback");
        assert!(default_diag.summary.contains("NTP timing fallback"));

        let ptp_ok = classify_timing_diagnostics(
            UdpPortProbeStatus::Bindable,
            UdpPortProbeStatus::Bindable,
            Some(0),
            TimingProtocolPreference::PtpWithNtpFallback,
        );
        assert!(ptp_ok.ptp_ports_available);
        assert_eq!(ptp_ok.configured_preference, "ptp_with_ntp_fallback");
        assert_eq!(ptp_ok.effective_mode, "ptp_available");
        assert!(!ptp_ok.ntp_fallback_active);
        assert!(ptp_ok.summary.contains("319/320"));
        assert!(ptp_ok.summary.contains("NTP fallback"));

        let ntp_only = classify_timing_diagnostics(
            UdpPortProbeStatus::Bindable,
            UdpPortProbeStatus::Bindable,
            Some(0),
            TimingProtocolPreference::NtpOnly,
        );
        assert!(ntp_only.ptp_ports_available);
        assert_eq!(ntp_only.effective_mode, "ntp_only");
        assert!(ntp_only.ntp_fallback_active);
        assert_eq!(ntp_only.configured_preference, "ntp_only");

        let restricted = classify_timing_diagnostics(
            UdpPortProbeStatus::RestrictedPrivileged,
            UdpPortProbeStatus::RestrictedPrivileged,
            Some(1024),
            TimingProtocolPreference::PtpWithNtpFallback,
        );
        assert!(!restricted.ptp_ports_available);
        assert_eq!(restricted.configured_preference, "ptp_with_ntp_fallback");
        assert_eq!(restricted.effective_mode, "ntp_fallback");
        assert!(restricted.ntp_fallback_active);
        assert!(restricted.summary.contains("privileged ports < 1024"));
        assert!(restricted.summary.contains("port-override PTP"));
        assert!(restricted.summary.contains("NTP timing fallback"));

        let busy = classify_timing_diagnostics(
            UdpPortProbeStatus::BusyInUse,
            UdpPortProbeStatus::Bindable,
            Some(0),
            TimingProtocolPreference::NtpWithPtpFallback,
        );
        assert!(!busy.ptp_ports_available);
        assert_eq!(busy.effective_mode, "ntp_fallback");
        assert!(busy.ntp_fallback_active);
        assert!(busy.summary.contains("busy"));
        assert!(busy.summary.contains("NTP timing fallback"));

        let ptp_forced_unavail = classify_timing_diagnostics(
            UdpPortProbeStatus::Unavailable,
            UdpPortProbeStatus::Unavailable,
            None,
            TimingProtocolPreference::PtpOnly,
        );
        assert!(!ptp_forced_unavail.ptp_ports_available);
        assert_eq!(ptp_forced_unavail.effective_mode, "ptp_only_unavailable");
        assert!(!ptp_forced_unavail.ntp_fallback_active);
        assert!(ptp_forced_unavail
            .summary
            .contains("THROWBEAM_TIMING_PROTOCOL=ptp-only"));
        assert!(!ptp_forced_unavail
            .summary
            .contains("will automatically use unprivileged NTP"));
    }

    #[test]
    fn test_classify_timing_diagnostics_ptp_only_consistency_when_restricted_or_busy() {
        let ptp_only_restricted = classify_timing_diagnostics(
            UdpPortProbeStatus::RestrictedPrivileged,
            UdpPortProbeStatus::RestrictedPrivileged,
            Some(1024),
            TimingProtocolPreference::PtpOnly,
        );
        assert!(!ptp_only_restricted.ptp_ports_available);
        assert_eq!(ptp_only_restricted.configured_preference, "ptp_only");
        assert_eq!(ptp_only_restricted.effective_mode, "ptp_only_unavailable");
        assert!(!ptp_only_restricted.ntp_fallback_active);
        assert!(ptp_only_restricted
            .summary
            .contains("privileged ports < 1024"));
        assert!(ptp_only_restricted
            .summary
            .contains("automatic NTP fallback disabled by THROWBEAM_TIMING_PROTOCOL=ptp-only"));

        let ptp_only_busy = classify_timing_diagnostics(
            UdpPortProbeStatus::BusyInUse,
            UdpPortProbeStatus::Bindable,
            Some(0),
            TimingProtocolPreference::PtpOnly,
        );
        assert!(!ptp_only_busy.ptp_ports_available);
        assert_eq!(ptp_only_busy.effective_mode, "ptp_only_unavailable");
        assert!(!ptp_only_busy.ntp_fallback_active);
        assert!(ptp_only_busy.summary.contains("busy"));
        assert!(ptp_only_busy
            .summary
            .contains("THROWBEAM_TIMING_PROTOCOL=ptp-only"));

        let ptp_only_bindable = classify_timing_diagnostics(
            UdpPortProbeStatus::Bindable,
            UdpPortProbeStatus::Bindable,
            Some(0),
            TimingProtocolPreference::PtpOnly,
        );
        assert!(ptp_only_bindable.ptp_ports_available);
        assert_eq!(ptp_only_bindable.effective_mode, "ptp_available");
        assert!(!ptp_only_bindable.ntp_fallback_active);
        assert!(ptp_only_bindable.summary.contains("PTP-only"));

        let ntp_only_restricted = classify_timing_diagnostics(
            UdpPortProbeStatus::RestrictedPrivileged,
            UdpPortProbeStatus::RestrictedPrivileged,
            Some(1024),
            TimingProtocolPreference::NtpOnly,
        );
        assert!(!ntp_only_restricted.ptp_ports_available);
        assert_eq!(ntp_only_restricted.effective_mode, "ntp_only");
        assert!(ntp_only_restricted.ntp_fallback_active);
    }

    #[test]
    fn test_scrub_sensitive_text_hardened_urls_ports_colon_prefixes_case_cgnat_and_bluez_macs() {
        let sample = "\
mDNS with port: Living-Room.local:7000 and kitchen-pod.local.:7100 and office-tv.local:7000.
URLs: rtsp://192.168.1.50:7000/1234 http://Living-Room.local/info http://Living-Room.local:7000/info
URL IPv6/CGNAT: rtsp://[fe80::1a2b:3c4d:5e6f:7a8b%wlp2s0]:7000/1234 https://100.64.10.20:8443/stream?peer=10.0.4.12
URL user@host: http://ALICE@STUDIO-HOST:7000/status
Colon tokens: ip:192.168.1.50 ip:192.168.1.50:7000 ip:100.100.42.7 peer:AA:BB:CC:DD:EE:01 bt:AA_BB_CC_DD_EE_FF host:Living-Room.local:7000 ipv6:fe80::1a2b:3c4d:5e6f:7a8b%wlp2s0 host:STUDIO-HOST
Case mismatch: user=ALICE (Alice) on STUDIO-HOST (Studio-Host)
CGNAT: 100.64.0.1 100.100.100.100:7000 100.127.255.254 ::ffff:100.64.1.2
BlueZ MACs: AA_BB_CC_DD_EE_FF bluez_output.11_22_33_44_55_66.1.monitor /org/bluez/hci0/dev_AB_CD_EF_01_23_45
Safe: 127.0.0.1:7000 rtsp://127.0.0.1:7000/info ::1 2001:db8::1 100.63.255.254 100.128.0.1 alsa_output.pci-0000_00_1f.3.analog-stereo.monitor 1920x1080@60";

        let scrubbed = scrub_sensitive_text_with_context(
            sample,
            Some("/home/alice"),
            Some("alice"),
            Some("studio-host"),
        );

        for forbidden in [
            "Living-Room.local",
            "kitchen-pod.local",
            "office-tv.local",
            "192.168.1.50",
            "10.0.4.12",
            "100.64.10.20",
            "100.100.42.7",
            "100.64.0.1",
            "100.100.100.100",
            "100.127.255.254",
            "100.64.1.2",
            "fe80::1a2b",
            "AA:BB:CC:DD:EE:01",
            "AA_BB_CC_DD_EE_FF",
            "11_22_33_44_55_66",
            "AB_CD_EF_01_23_45",
            "STUDIO-HOST",
            "Studio-Host",
            "ALICE",
            "Alice",
        ] {
            assert!(
                !scrubbed.contains(forbidden),
                "hardened scrubber leaked '{forbidden}':\n{scrubbed}"
            );
        }

        for expected in [
            "rtsp://<REDACTED_LAN_IP>/1234",
            "http://<REDACTED_MDNS_HOST>/info",
            "rtsp://[<REDACTED_IPV6_LOCAL>]/1234",
            "https://<REDACTED_LAN_IP>/stream?peer=<REDACTED_LAN_IP>",
            "http://<REDACTED_USER>@<REDACTED_HOST>:7000/status",
            "ip:<REDACTED_LAN_IP>",
            "peer:<REDACTED_MAC>",
            "bt:<REDACTED_MAC>",
            "host:<REDACTED_MDNS_HOST>",
            "ipv6:<REDACTED_IPV6_LOCAL>",
            "host:<REDACTED_HOST>",
            "bluez_output.<REDACTED_MAC>.1.monitor",
            "/org/bluez/hci0/dev_<REDACTED_MAC>",
            // Safe diagnostics preserved intact:
            "127.0.0.1:7000",
            "rtsp://127.0.0.1:7000/info",
            "::1",
            "2001:db8::1",
            "100.63.255.254",
            "100.128.0.1",
            "alsa_output.pci-0000_00_1f.3.analog-stereo.monitor",
            "1920x1080@60",
        ] {
            assert!(
                scrubbed.contains(expected),
                "hardened scrubber missing expected output '{expected}':\n{scrubbed}"
            );
        }

        // Verify placeholder-collision safety when username/hostname collide with placeholder words
        // and longer-first matching when hostname embeds username (`alice-laptop` vs `alice`).
        let collision = scrub_sensitive_text_with_context(
            "Account user on host at /home/user/.config",
            Some("/home/user"),
            Some("user"),
            Some("host"),
        );
        assert_eq!(
            collision,
            "Account <REDACTED_USER> on <REDACTED_HOST> at <REDACTED_HOME>/.config"
        );

        let longer_host = scrub_sensitive_text_with_context(
            "ALICE on ALICE-LAPTOP",
            Some("/home/alice"),
            Some("alice"),
            Some("alice-laptop"),
        );
        assert_eq!(longer_host, "<REDACTED_USER> on <REDACTED_HOST>");
    }

    #[test]
    fn test_pipewire_audio_probe_loop_timer_exits_cleanly_on_stalled_daemon() {
        use std::os::unix::net::UnixStream;

        let (client, mut stalled_server) = UnixStream::pair().expect("create unix socketpair");
        let client_fd = OwnedFd::from(client);

        let started = Instant::now();
        let handle = thread::Builder::new()
            .name("throwbeam-test-stalled-pw".to_string())
            .spawn(move || -> Option<PipeWireAudioProbe> {
                pw::init();
                let mainloop = match pw::main_loop::MainLoopRc::new(None) {
                    Ok(ml) => ml,
                    Err(e) => {
                        eprintln!(
                            "[skip] stalled PipeWire probe test skipped: pw mainloop init failed ({e})"
                        );
                        return None;
                    }
                };
                let context = match pw::context::ContextRc::new(&mainloop, None) {
                    Ok(ctx) => ctx,
                    Err(e) => {
                        eprintln!(
                            "[skip] stalled PipeWire probe test skipped: pw context init failed ({e}; client.conf or PipeWire modules unavailable)"
                        );
                        return None;
                    }
                };
                let core = match context.connect_fd_rc(client_fd, None) {
                    Ok(core) => core,
                    Err(e) => {
                        eprintln!(
                            "[skip] stalled PipeWire probe test skipped: pw connect_fd_rc failed ({e}; libpipewire-0.3-modules unavailable)"
                        );
                        return None;
                    }
                };
                Some(probe_pipewire_audio_monitor_on_core(
                    &mainloop,
                    &core,
                    Duration::from_millis(120),
                ))
            })
            .expect("spawn stalled pw probe thread");

        let Some(probe) = handle
            .join()
            .expect("stalled pw probe thread must exit cleanly instead of hanging")
        else {
            return;
        };
        let elapsed = started.elapsed();

        assert!(!probe.daemon_reachable);
        assert_eq!(probe.audio_sink_count, 0);
        assert_eq!(probe.monitor_port_count, 0);
        assert_eq!(probe.active_playback_streams, 0);
        assert!(
            elapsed >= Duration::from_millis(90) && elapsed < Duration::from_secs(2),
            "internal PipeWire loop timer must terminate stalled probe promptly (elapsed={elapsed:?})"
        );

        // Drain any initial PipeWire handshake bytes from the server peer and assert EOF,
        // confirming the client socket FD was cleanly closed and not leaked.
        stalled_server
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("set read timeout");
        let mut drain_buf = [0u8; 4096];
        let mut saw_eof = false;
        for _ in 0..16 {
            match stalled_server.read(&mut drain_buf) {
                Ok(0) => {
                    saw_eof = true;
                    break;
                }
                Ok(_) => continue,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => panic!("expected clean EOF on closed PipeWire client FD, got {err}"),
            }
        }
        assert!(
            saw_eof,
            "stalled PipeWire server peer must observe EOF after probe exits"
        );
    }

    #[test]
    fn test_run_command_stdout_with_timeout_kills_hung_child_and_drains_large_stdout() {
        // 1. Hung child process must be killed and reaped on timeout (never orphaned or zombied).
        let pid_file = env::temp_dir().join(format!(
            "throwbeam-doctor-timeout-pid-{}.tmp",
            std::process::id()
        ));
        let _ = fs::remove_file(&pid_file);

        let mut hung_cmd = Command::new("sh");
        hung_cmd
            .args(["-c", "echo $$ > \"$1\"; exec sleep 30", "_"])
            .arg(&pid_file);

        let t0 = Instant::now();
        let hung_res = run_command_stdout_with_timeout(&mut hung_cmd, Duration::from_millis(200));
        let elapsed = t0.elapsed();
        assert!(hung_res.is_none(), "hung command must time out cleanly");
        assert!(
            elapsed < Duration::from_secs(2),
            "hung command timeout must stay bounded (elapsed={elapsed:?})"
        );

        if let Ok(pid_str) = fs::read_to_string(&pid_file) {
            let _ = fs::remove_file(&pid_file);
            if let Ok(child_pid) = pid_str.trim().parse::<u32>() {
                assert!(
                    !Path::new(&format!("/proc/{child_pid}")).exists(),
                    "timed-out child PID {child_pid} must be killed and reaped (not orphaned or zombie)"
                );
            }
        }

        // 2. Large stdout exceeding Linux's 64 KiB pipe buffer must drain without deadlocking.
        let mut large_cmd = Command::new("sh");
        large_cmd.args([
            "-c",
            "i=0; while [ \"$i\" -lt 2500 ]; do printf '%d\\talsa_output.sink_%d.monitor\\tPipeWire\\tfloat32le\\tSUSPENDED\\n' \"$i\" \"$i\"; i=$((i+1)); done",
        ]);
        let large_out = run_command_stdout_with_timeout(&mut large_cmd, Duration::from_secs(5))
            .expect("large stdout command must succeed without pipe deadlock");
        assert!(
            large_out.len() > 65_536,
            "expected > 64 KiB stdout to exercise concurrent pipe draining (got {} B)",
            large_out.len()
        );
        assert_eq!(
            parse_pactl_monitor_sources_count(&String::from_utf8_lossy(&large_out)),
            2500
        );

        // 3. Non-zero exit status returns None cleanly.
        let mut fail_cmd = Command::new("sh");
        fail_cmd.args(["-c", "exit 1"]);
        assert!(run_command_stdout_with_timeout(&mut fail_cmd, Duration::from_secs(1)).is_none());
    }

    #[test]
    fn test_probe_udp_port_status_non_destructive_busy_and_bindable() {
        // Hold an ephemeral port so `probe_udp_port_status` reliably observes `BusyInUse`.
        let held = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind ephemeral UDP socket");
        let busy_port = held.local_addr().expect("local addr").port();
        assert_eq!(
            probe_udp_port_status(busy_port),
            UdpPortProbeStatus::BusyInUse
        );
        drop(held);

        // Ephemeral port 0 is always bindable and immediately dropped without leaking sockets.
        assert_eq!(probe_udp_port_status(0), UdpPortProbeStatus::Bindable);

        // Live PTP 319/320 probe must never panic or fail regardless of host capabilities.
        let timing = probe_timing_diagnostics();
        assert!(!timing.summary.is_empty());
        assert!(!timing.effective_mode.is_empty());
    }

    #[test]
    fn test_evaluate_adaptive_bitrate_readiness_per_encoder_matrix() {
        let vaapi_full = VaApiDiagnostics {
            available: true,
            render_node: Some("/dev/dri/renderD128".to_string()),
            va_version: Some("1.24".to_string()),
            driver_vendor: Some("Intel iHD".to_string()),
            vpp_supported: true,
            h264_profiles: vec!["H264ConstrainedBaseline".to_string()],
            h264_entrypoints: vec!["VAEntrypointEncSliceLP".to_string()],
            rate_control_modes: vec!["CBR".to_string(), "VBR".to_string(), "CQP".to_string()],
            error: None,
        };
        let openh264_ok = OpenH264Diagnostics {
            available: true,
            library_name: Some("libopenh264.so.8".to_string()),
        };
        let x264_ok = X264Diagnostics {
            available: true,
            library_name: Some("libx264.so.164".to_string()),
            api_build: Some(164),
        };

        let all_ready = evaluate_adaptive_bitrate_readiness(&vaapi_full, &openh264_ok, &x264_ok);
        assert!(all_ready.any_encoder_ready);
        assert_eq!(all_ready.preferred_ready_backend.as_deref(), Some("vaapi"));
        assert!(all_ready.vaapi.dynamic_bitrate_ready);
        assert_eq!(all_ready.vaapi.detail, "ready (CBR, VBR)");
        assert!(all_ready.openh264.dynamic_bitrate_ready);
        assert!(all_ready
            .openh264
            .mechanism
            .contains("ENCODER_OPTION_BITRATE"));
        assert!(all_ready.x264.dynamic_bitrate_ready);
        assert_eq!(all_ready.x264.mechanism, "x264_encoder_reconfig");
        assert!(all_ready.x264.detail.contains("build 164"));

        let vaapi_cqp_only = VaApiDiagnostics {
            rate_control_modes: vec!["CQP".to_string()],
            ..vaapi_full.clone()
        };
        let sw_fallback =
            evaluate_adaptive_bitrate_readiness(&vaapi_cqp_only, &openh264_ok, &x264_ok);
        assert!(sw_fallback.any_encoder_ready);
        assert!(!sw_fallback.vaapi.dynamic_bitrate_ready);
        assert!(sw_fallback.vaapi.detail.contains("CQP-only"));
        assert_eq!(
            sw_fallback.preferred_ready_backend.as_deref(),
            Some("openh264")
        );

        let x264_only = evaluate_adaptive_bitrate_readiness(
            &VaApiDiagnostics::default(),
            &OpenH264Diagnostics::default(),
            &x264_ok,
        );
        assert!(x264_only.any_encoder_ready);
        assert_eq!(
            x264_only.preferred_ready_backend.as_deref(),
            Some("libx264")
        );

        let none_ready = evaluate_adaptive_bitrate_readiness(
            &VaApiDiagnostics::default(),
            &OpenH264Diagnostics::default(),
            &X264Diagnostics::default(),
        );
        assert!(!none_ready.any_encoder_ready);
        assert_eq!(none_ready.preferred_ready_backend, None);
        assert!(!none_ready.vaapi.dynamic_bitrate_ready);
        assert!(!none_ready.openh264.dynamic_bitrate_ready);
        assert!(!none_ready.x264.dynamic_bitrate_ready);
    }

    #[test]
    fn test_audio_only_readiness_independent_of_wayland_portal_and_speaker_discovery() {
        let both_disc = evaluate_speaker_discovery_readiness(true, true);
        assert!(both_disc.display_service_ready);
        assert!(both_disc.raop_service_ready);
        assert_eq!(
            both_disc.available_transports,
            vec!["avahi-dbus".to_string(), "mdns-udp-5353".to_string()]
        );
        assert!(!both_disc.summary.to_ascii_lowercase().contains("airplay"));
        assert!(both_disc.summary.contains("_raop._tcp"));

        let avahi_only = evaluate_speaker_discovery_readiness(true, false);
        assert!(avahi_only.display_service_ready && avahi_only.raop_service_ready);
        assert_eq!(avahi_only.available_transports, vec!["avahi-dbus"]);

        let mdns_only = evaluate_speaker_discovery_readiness(false, true);
        assert!(mdns_only.display_service_ready && mdns_only.raop_service_ready);
        assert_eq!(mdns_only.available_transports, vec!["mdns-udp-5353"]);

        let no_disc = evaluate_speaker_discovery_readiness(false, false);
        assert!(!no_disc.display_service_ready && !no_disc.raop_service_ready);
        assert!(no_disc.available_transports.is_empty());
        assert!(no_disc.summary.contains("Direct-IP"));

        // PipeWire monitor ready with zero Wayland/portal involvement.
        let pw_ready = evaluate_audio_only_readiness(true, 2, 4, 1, true, 2, both_disc.clone());
        assert!(pw_ready.ready);
        assert!(!pw_ready.requires_wayland_portal);
        assert!(pw_ready.audio_monitor_available);
        assert!(pw_ready
            .summary
            .contains("independently of Wayland ScreenCast portal"));

        // PulseAudio monitor fallback without PipeWire daemon.
        let pa_ready = evaluate_audio_only_readiness(false, 0, 0, 0, true, 1, avahi_only);
        assert!(pa_ready.ready);
        assert!(!pa_ready.requires_wayland_portal);
        assert!(pa_ready.audio_monitor_available);
        assert!(pa_ready.summary.contains("PulseAudio monitor source"));

        // PipeWire daemon reachable even with zero physical sinks (ephemeral virtual sink path).
        let pw_virtual = evaluate_audio_only_readiness(true, 0, 0, 0, false, 0, mdns_only);
        assert!(pw_virtual.ready);
        assert!(!pw_virtual.audio_monitor_available);
        assert!(pw_virtual.summary.contains("ephemeral virtual sink"));

        // No PipeWire or PulseAudio monitor at all.
        let none_audio = evaluate_audio_only_readiness(false, 0, 0, 0, false, 0, no_disc);
        assert!(!none_audio.ready);
        assert!(!none_audio.requires_wayland_portal);
        assert!(!none_audio.audio_monitor_available);

        // Parse pactl output containing Bluetooth MAC monitor names and confirm only count is returned.
        let sample_pactl = "\
45\talsa_output.pci-0000_00_1f.3.analog-stereo.monitor\tPipeWire\tfloat32le 2ch 48000Hz\tSUSPENDED
46\talsa_input.pci-0000_00_1f.3.analog-stereo\tPipeWire\tfloat32le 2ch 48000Hz\tSUSPENDED
52\tbluez_output.AA_BB_CC_DD_EE_FF.1.MONITOR\tPipeWire\tfloat32le 2ch 48000Hz\tRUNNING
";
        assert_eq!(parse_pactl_monitor_sources_count(sample_pactl), 2);
        assert_eq!(parse_pactl_monitor_sources_count(""), 0);
    }

    // Minimal `serde::Serializer` producing valid JSON inside `throwbeam-linux` unit tests
    // without adding a `serde_json` dependency to `linux/Cargo.toml`.
    struct TestJsonSerializer {
        out: String,
        pretty: bool,
        indent: usize,
    }

    impl TestJsonSerializer {
        fn to_json<T: Serialize>(value: &T, pretty: bool) -> String {
            let mut ser = Self {
                out: String::new(),
                pretty,
                indent: 0,
            };
            value.serialize(&mut ser).expect("serialize to test JSON");
            ser.out
        }

        fn push_escaped_str(&mut self, s: &str) {
            self.out.push('"');
            for ch in s.chars() {
                match ch {
                    '"' => self.out.push_str("\\\""),
                    '\\' => self.out.push_str("\\\\"),
                    '\n' => self.out.push_str("\\n"),
                    '\r' => self.out.push_str("\\r"),
                    '\t' => self.out.push_str("\\t"),
                    c if c.is_control() => self.out.push_str(&format!("\\u{:04x}", c as u32)),
                    c => self.out.push(c),
                }
            }
            self.out.push('"');
        }

        fn push_indent(&mut self) {
            if self.pretty {
                for _ in 0..self.indent {
                    self.out.push_str("  ");
                }
            }
        }
    }

    #[derive(Debug)]
    struct TestSerError(String);

    impl std::fmt::Display for TestSerError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for TestSerError {}

    impl serde::ser::Error for TestSerError {
        fn custom<T: std::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    impl<'a> serde::Serializer for &'a mut TestJsonSerializer {
        type Ok = ();
        type Error = TestSerError;
        type SerializeSeq = TestCompound<'a>;
        type SerializeTuple = TestCompound<'a>;
        type SerializeTupleStruct = TestCompound<'a>;
        type SerializeTupleVariant = TestCompound<'a>;
        type SerializeMap = TestCompound<'a>;
        type SerializeStruct = TestCompound<'a>;
        type SerializeStructVariant = TestCompound<'a>;

        fn serialize_bool(self, v: bool) -> Result<(), Self::Error> {
            self.out.push_str(if v { "true" } else { "false" });
            Ok(())
        }
        fn serialize_i8(self, v: i8) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_i16(self, v: i16) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_i32(self, v: i32) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_i64(self, v: i64) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_u8(self, v: u8) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_u16(self, v: u16) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_u32(self, v: u32) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_u64(self, v: u64) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_f32(self, v: f32) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_f64(self, v: f64) -> Result<(), Self::Error> {
            self.out.push_str(&v.to_string());
            Ok(())
        }
        fn serialize_char(self, v: char) -> Result<(), Self::Error> {
            self.push_escaped_str(&v.to_string());
            Ok(())
        }
        fn serialize_str(self, v: &str) -> Result<(), Self::Error> {
            self.push_escaped_str(v);
            Ok(())
        }
        fn serialize_bytes(self, v: &[u8]) -> Result<(), Self::Error> {
            self.out.push_str(&format!("{v:?}"));
            Ok(())
        }
        fn serialize_none(self) -> Result<(), Self::Error> {
            self.out.push_str("null");
            Ok(())
        }
        fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Self::Error> {
            value.serialize(self)
        }
        fn serialize_unit(self) -> Result<(), Self::Error> {
            self.out.push_str("null");
            Ok(())
        }
        fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Self::Error> {
            self.out.push_str("null");
            Ok(())
        }
        fn serialize_unit_variant(
            self,
            _name: &'static str,
            _variant_index: u32,
            variant: &'static str,
        ) -> Result<(), Self::Error> {
            self.push_escaped_str(variant);
            Ok(())
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _name: &'static str,
            value: &T,
        ) -> Result<(), Self::Error> {
            value.serialize(self)
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _name: &'static str,
            _variant_index: u32,
            variant: &'static str,
            value: &T,
        ) -> Result<(), Self::Error> {
            self.out.push('{');
            self.push_escaped_str(variant);
            self.out.push(':');
            value.serialize(&mut *self)?;
            self.out.push('}');
            Ok(())
        }
        fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
            self.out.push('[');
            self.indent += 1;
            Ok(TestCompound {
                ser: self,
                first: true,
            })
        }
        fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
            self.serialize_seq(Some(len))
        }
        fn serialize_tuple_struct(
            self,
            _name: &'static str,
            len: usize,
        ) -> Result<Self::SerializeTupleStruct, Self::Error> {
            self.serialize_seq(Some(len))
        }
        fn serialize_tuple_variant(
            self,
            _name: &'static str,
            _variant_index: u32,
            _variant: &'static str,
            len: usize,
        ) -> Result<Self::SerializeTupleVariant, Self::Error> {
            self.serialize_seq(Some(len))
        }
        fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
            self.out.push('{');
            self.indent += 1;
            Ok(TestCompound {
                ser: self,
                first: true,
            })
        }
        fn serialize_struct(
            self,
            _name: &'static str,
            len: usize,
        ) -> Result<Self::SerializeStruct, Self::Error> {
            self.serialize_map(Some(len))
        }
        fn serialize_struct_variant(
            self,
            _name: &'static str,
            _variant_index: u32,
            _variant: &'static str,
            len: usize,
        ) -> Result<Self::SerializeStructVariant, Self::Error> {
            self.serialize_map(Some(len))
        }
    }

    struct TestCompound<'a> {
        ser: &'a mut TestJsonSerializer,
        first: bool,
    }

    impl serde::ser::SerializeSeq for TestCompound<'_> {
        type Ok = ();
        type Error = TestSerError;

        fn serialize_element<T: ?Sized + Serialize>(
            &mut self,
            value: &T,
        ) -> Result<(), Self::Error> {
            if !self.first {
                self.ser.out.push(',');
            }
            self.first = false;
            if self.ser.pretty {
                self.ser.out.push('\n');
                self.ser.push_indent();
            }
            value.serialize(&mut *self.ser)
        }

        fn end(self) -> Result<(), Self::Error> {
            self.ser.indent -= 1;
            if self.ser.pretty && !self.first {
                self.ser.out.push('\n');
                self.ser.push_indent();
            }
            self.ser.out.push(']');
            Ok(())
        }
    }

    impl serde::ser::SerializeTuple for TestCompound<'_> {
        type Ok = ();
        type Error = TestSerError;
        fn serialize_element<T: ?Sized + Serialize>(
            &mut self,
            value: &T,
        ) -> Result<(), Self::Error> {
            serde::ser::SerializeSeq::serialize_element(self, value)
        }
        fn end(self) -> Result<(), Self::Error> {
            serde::ser::SerializeSeq::end(self)
        }
    }

    impl serde::ser::SerializeTupleStruct for TestCompound<'_> {
        type Ok = ();
        type Error = TestSerError;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
            serde::ser::SerializeSeq::serialize_element(self, value)
        }
        fn end(self) -> Result<(), Self::Error> {
            serde::ser::SerializeSeq::end(self)
        }
    }

    impl serde::ser::SerializeTupleVariant for TestCompound<'_> {
        type Ok = ();
        type Error = TestSerError;
        fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
            serde::ser::SerializeSeq::serialize_element(self, value)
        }
        fn end(self) -> Result<(), Self::Error> {
            serde::ser::SerializeSeq::end(self)
        }
    }

    impl serde::ser::SerializeMap for TestCompound<'_> {
        type Ok = ();
        type Error = TestSerError;
        fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
            if !self.first {
                self.ser.out.push(',');
            }
            self.first = false;
            if self.ser.pretty {
                self.ser.out.push('\n');
                self.ser.push_indent();
            }
            key.serialize(&mut *self.ser)?;
            self.ser
                .out
                .push_str(if self.ser.pretty { ": " } else { ":" });
            Ok(())
        }
        fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
            value.serialize(&mut *self.ser)
        }
        fn end(self) -> Result<(), Self::Error> {
            self.ser.indent -= 1;
            if self.ser.pretty && !self.first {
                self.ser.out.push('\n');
                self.ser.push_indent();
            }
            self.ser.out.push('}');
            Ok(())
        }
    }

    impl serde::ser::SerializeStruct for TestCompound<'_> {
        type Ok = ();
        type Error = TestSerError;
        fn serialize_field<T: ?Sized + Serialize>(
            &mut self,
            key: &'static str,
            value: &T,
        ) -> Result<(), Self::Error> {
            if !self.first {
                self.ser.out.push(',');
            }
            self.first = false;
            if self.ser.pretty {
                self.ser.out.push('\n');
                self.ser.push_indent();
            }
            self.ser.push_escaped_str(key);
            self.ser
                .out
                .push_str(if self.ser.pretty { ": " } else { ":" });
            value.serialize(&mut *self.ser)
        }
        fn end(self) -> Result<(), Self::Error> {
            serde::ser::SerializeMap::end(self)
        }
    }

    impl serde::ser::SerializeStructVariant for TestCompound<'_> {
        type Ok = ();
        type Error = TestSerError;
        fn serialize_field<T: ?Sized + Serialize>(
            &mut self,
            key: &'static str,
            value: &T,
        ) -> Result<(), Self::Error> {
            serde::ser::SerializeStruct::serialize_field(self, key, value)
        }
        fn end(self) -> Result<(), Self::Error> {
            serde::ser::SerializeMap::end(self)
        }
    }

    #[test]
    fn test_doctor_bundle_and_json_scrubbing_across_all_new_v02_fields_zero_pii_leaks() {
        // Construct a report with synthetic local IPv4, IPv6 (link-local, ULA, bracketed :port,
        // IPv4-mapped), hostname, `.local` mDNS hostnames, colon/dash MACs, `$USER`, and `$HOME`
        // injected into EVERY new diagnostic field and bundle section.
        let tainted = DoctorReport {
            crate_version: "0.2.0".to_string(),
            rustc_version: "rustc 1.89.0 (/home/alice/rust)".to_string(),
            os_pretty_name: "Ubuntu 24.04 on studio-workstation".to_string(),
            kernel_release: "6.8.0-generic".to_string(),
            env_health: EnvHealthDiagnostics {
                xdg_session_type: "tty".to_string(),
                wayland_display_set: false,
                running_in_snap: false,
                xdg_runtime_dir_valid: true,
                dbus_session_bus_set: false,
                dbus_session_bus_reachable: false,
            },
            pipewire: PipeWireDiagnostics {
                library_version: "1.0.5".to_string(),
                headers_version: "1.0.5".to_string(),
                daemon_socket_present: true,
            },
            dri_render_nodes: vec!["/dev/dri/renderD128".to_string()],
            vaapi: VaApiDiagnostics {
                available: true,
                render_node: Some("/dev/dri/renderD128".to_string()),
                va_version: Some("1.24".to_string()),
                driver_vendor: Some("Intel iHD on studio-workstation".to_string()),
                vpp_supported: true,
                h264_profiles: vec!["H264ConstrainedBaseline".to_string()],
                h264_entrypoints: vec!["VAEntrypointEncSliceLP".to_string()],
                rate_control_modes: vec!["CBR".to_string(), "VBR".to_string()],
                error: Some("probe on 192.168.1.50 failed".to_string()),
            },
            openh264: OpenH264Diagnostics {
                available: true,
                library_name: Some("libopenh264.so.8".to_string()),
            },
            x264: X264Diagnostics {
                available: true,
                library_name: Some("libx264.so.164".to_string()),
                api_build: Some(164),
            },
            status_notifier_watcher_available: false,
            wifi: WifiDiagnostics {
                has_wifi: true,
                signal_dbm: -52,
                link_quality: 58,
                recommended_resolution: "1080p".to_string(),
            },
            state_presence: StatePresenceDiagnostics {
                credential_vault_present: true,
                monitor_restore_token_present: false,
                window_restore_token_present: false,
                virtual_restore_token_present: false,
            },
            timing: TimingDiagnostics {
                ptp_event_port_319: UdpPortProbeStatus::BusyInUse,
                ptp_general_port_320: UdpPortProbeStatus::RestrictedPrivileged,
                ptp_ports_available: false,
                unprivileged_port_start: Some(1024),
                configured_preference: "ntp_with_ptp_fallback".to_string(),
                effective_mode: "ntp_fallback".to_string(),
                ntp_fallback_active: true,
                summary: "PTP bind busy on 192.168.42.9:319 and [fd12:3456:789a::42]:320 (host studio-workstation, peer 10.0.4.12, loopback 127.0.0.1:7000).".to_string(),
            },
            adaptive_bitrate: AdaptiveBitrateDiagnostics {
                any_encoder_ready: true,
                preferred_ready_backend: Some("vaapi".to_string()),
                vaapi: EncoderAbrReadiness {
                    backend: "vaapi".to_string(),
                    encoder_available: true,
                    dynamic_bitrate_ready: true,
                    mechanism: "VAEncMiscParameterTypeRateControl + HRD".to_string(),
                    detail: "ready (CBR, VBR) on 172.16.8.4. mac AA:BB:CC:DD:EE:01.".to_string(),
                },
                openh264: EncoderAbrReadiness {
                    backend: "openh264".to_string(),
                    encoder_available: true,
                    dynamic_bitrate_ready: true,
                    mechanism: "SetOption(ENCODER_OPTION_BITRATE)".to_string(),
                    detail: "ready (/home/alice/libopenh264.so.8) [fe80::1a2b:3c4d:5e6f:7a8b%wlp2s0]:7000".to_string(),
                },
                x264: EncoderAbrReadiness {
                    backend: "libx264".to_string(),
                    encoder_available: true,
                    dynamic_bitrate_ready: true,
                    mechanism: "x264_encoder_reconfig".to_string(),
                    detail: "ready for alice on ::ffff:192.168.1.99 and 169.254.11.22".to_string(),
                },
            },
            audio_only: AudioOnlyDiagnostics {
                ready: true,
                requires_wayland_portal: false,
                audio_monitor_available: true,
                pipewire_daemon_reachable: true,
                pipewire_audio_sink_count: 1,
                pipewire_monitor_port_count: 2,
                pipewire_active_playback_streams: 1,
                pulseaudio_socket_present: true,
                pulseaudio_monitor_source_count: 1,
                speaker_discovery: SpeakerDiscoveryDiagnostics {
                    avahi_dbus_available: true,
                    mdns_udp_5353_bindable: true,
                    display_service_ready: true,
                    raop_service_ready: true,
                    available_transports: vec![
                        "avahi-dbus".to_string(),
                        "mdns-udp-5353".to_string(),
                    ],
                    summary: "Ready for _raop._tcp discovery near Living-Room-Speaker.local and kitchen-pod.local. (MAC 12-34-56-78-9a-bc)".to_string(),
                },
                summary: "PipeWire monitor ready on studio-workstation (user alice, fe80::99:88%eth0, 192.168.1.50.) independent of portal; ::1 safe".to_string(),
            },
            nvenc: NvencProbeInfo {
                available: true,
                driver_api_version: Some("12.2".to_string()),
                dynamic_bitrate_ready: true,
                detail: "NVENC API 12.2 ready on studio-workstation (/home/alice/nvenc)".to_string(),
            },
            inhibit_portal: InhibitPortalDiagnostics {
                available: true,
                portal_version: Some(3),
                monitor_supported: true,
                detail: "org.freedesktop.portal.Inhibit v3 ready on studio-workstation".to_string(),
            },
            mpris: MprisDiagnostics {
                dbus_accessible: true,
                active_player_count: 1,
                playing_player_count: 1,
                artwork_policy: "local_file_only_png_reencode_max_512px_zero_ssrf".to_string(),
                detail: "MPRIS2 ready for alice (1 player)".to_string(),
            },
            security_posture: SecurityPostureDiagnostics {
                process_hardening: ProcessHardeningReport {
                    dumpable_disabled: false,
                    core_dumps_disabled: true,
                    skipped_by_env: false,
                    prctl_error: None,
                    rlimit_error: None,
                },
                credential_vault_present: true,
                credential_vault_mode: Some("0600".to_string()),
                credential_vault_mode_0600: true,
                credential_vault_is_symlink: false,
                settings_present: true,
                settings_mode: Some("0600".to_string()),
                settings_mode_0600: true,
                summary:
                    "RLIMIT_CORE=0 (core dumps disabled, xdg-desktop-portal compatible); vault mode 0600 on studio-workstation"
                        .to_string(),
            },
        };

        let forbidden = [
            "/home/alice",
            "alice",
            "studio-workstation",
            "192.168.1.50",
            "192.168.42.9",
            "192.168.1.99",
            "10.0.4.12",
            "172.16.8.4",
            "169.254.11.22",
            "fd12:3456:789a::42",
            "fe80::1a2b:3c4d:5e6f:7a8b",
            "fe80::99:88",
            "AA:BB:CC:DD:EE:01",
            "12-34-56-78-9a-bc",
            "Living-Room-Speaker.local",
            "kitchen-pod.local",
        ];

        // 1. Verify plain-text `doctor --bundle` output scrubs every new diagnostic line cleanly.
        let bundle = tainted.render_bundle_text_with_context(
            Some("/home/alice"),
            Some("alice"),
            Some("studio-workstation"),
        );
        for secret in forbidden {
            assert!(
                !bundle.contains(secret),
                "doctor --bundle leaked '{secret}':\n{bundle}"
            );
        }
        assert!(!bundle.to_ascii_lowercase().contains("airplay"));
        for preserved in [
            "[Timing Protocol (PTP / NTP)]",
            "PTP UDP 319 (Event)   : busy_in_use",
            "PTP UDP 320 (General) : restricted_privileged",
            "Effective Timing Mode : ntp_fallback (ntp_fallback_active=true)",
            "[Adaptive Bitrate (ABR) Readiness]",
            "ABR Ready             : true (preferred: vaapi)",
            "VAEncMiscParameterTypeRateControl + HRD",
            "SetOption(ENCODER_OPTION_BITRATE)",
            "x264_encoder_reconfig",
            "[Audio-Only & Speaker Discovery]",
            "Audio-Only Ready      : true (Wayland ScreenCast portal required=false)",
            "Speaker Discovery     : primary-display=ready, _raop._tcp=ready",
            "[Security Posture]",
            "Core Dumps Disabled   : true (RLIMIT_CORE=0, env_override=false, xdg-desktop-portal compatible)",
            "127.0.0.1:7000",
            "::1",
            "<REDACTED_HOME>",
            "<REDACTED_USER>",
            "<REDACTED_HOST>",
            "<REDACTED_LAN_IP>",
            "<REDACTED_IPV6_LOCAL>",
            "<REDACTED_MAC>",
            "<REDACTED_MDNS_HOST>",
        ] {
            assert!(
                bundle.contains(preserved),
                "doctor --bundle missing expected safe token '{preserved}':\n{bundle}"
            );
        }

        // 2. Verify structured `DoctorReport::scrub_with_context` -> pretty & compact JSON
        //    scrubs every new JSON field with zero PII leaks.
        let scrubbed_report = tainted.scrub_with_context(
            Some("/home/alice"),
            Some("alice"),
            Some("studio-workstation"),
        );
        let scrubbed_pretty_json = TestJsonSerializer::to_json(&scrubbed_report, true);
        let scrubbed_compact_json = TestJsonSerializer::to_json(&scrubbed_report, false);
        for (label, json) in [
            ("scrubbed pretty JSON", &scrubbed_pretty_json),
            ("scrubbed compact JSON", &scrubbed_compact_json),
        ] {
            for secret in forbidden {
                assert!(!json.contains(secret), "{label} leaked '{secret}':\n{json}");
            }
            assert!(!json.to_ascii_lowercase().contains("airplay"));
            for expected_key in [
                "\"timing\"",
                "\"ptp_event_port_319\"",
                "\"ptp_general_port_320\"",
                "\"ntp_fallback_active\"",
                "\"adaptive_bitrate\"",
                "\"any_encoder_ready\"",
                "\"dynamic_bitrate_ready\"",
                "\"audio_only\"",
                "\"requires_wayland_portal\"",
                "\"audio_monitor_available\"",
                "\"speaker_discovery\"",
                "\"display_service_ready\"",
                "\"raop_service_ready\"",
            ] {
                assert!(
                    json.contains(expected_key),
                    "{label} missing expected key {expected_key}:\n{json}"
                );
            }
        }

        // 3. Also verify direct text-level scrubbing of raw unscrubbed JSON (both pretty and
        //    compact `"key":"value"` forms) catches every IPv4/IPv6/hostname/MAC.
        let raw_pretty_json = TestJsonSerializer::to_json(&tainted, true);
        let raw_compact_json = TestJsonSerializer::to_json(&tainted, false);
        for (label, raw_json) in [
            ("raw pretty JSON", &raw_pretty_json),
            ("raw compact JSON", &raw_compact_json),
        ] {
            let scrubbed_raw = scrub_sensitive_text_with_context(
                raw_json,
                Some("/home/alice"),
                Some("alice"),
                Some("studio-workstation"),
            );
            for secret in forbidden {
                assert!(
                    !scrubbed_raw.contains(secret),
                    "scrubbing {label} leaked '{secret}':\n{scrubbed_raw}"
                );
            }
        }
    }

    #[test]
    fn test_doctor_report_v01_backwards_compat_deserialization_defaults_new_fields() {
        use serde::de::value::{BorrowedStrDeserializer, MapDeserializer};
        use serde::de::IntoDeserializer;

        // Build a minimal v0.1.x value tree omitting `timing`, `adaptive_bitrate`, and `audio_only`.
        #[derive(Clone)]
        enum TestVal {
            Str(&'static str),
            Bool(bool),
            I32(i32),
            None,
            EmptySeq,
            Map(Vec<(&'static str, TestVal)>),
        }

        impl<'de> serde::de::IntoDeserializer<'de, serde::de::value::Error> for TestVal {
            type Deserializer = Self;

            fn into_deserializer(self) -> Self::Deserializer {
                self
            }
        }

        impl<'de> serde::Deserializer<'de> for TestVal {
            type Error = serde::de::value::Error;

            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                match self {
                    TestVal::Str(s) => visitor.visit_borrowed_str(s),
                    TestVal::Bool(b) => visitor.visit_bool(b),
                    TestVal::I32(n) => visitor.visit_i32(n),
                    TestVal::None => visitor.visit_none(),
                    TestVal::EmptySeq => {
                        let empty: Vec<&'static str> = Vec::new();
                        empty.into_deserializer().deserialize_seq(visitor)
                    }
                    TestVal::Map(entries) => {
                        let map_de = MapDeserializer::new(
                            entries
                                .into_iter()
                                .map(|(k, v)| (BorrowedStrDeserializer::new(k), v)),
                        );
                        visitor.visit_map(map_de)
                    }
                }
            }

            fn deserialize_option<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                match self {
                    TestVal::None => visitor.visit_none(),
                    other => visitor.visit_some(other),
                }
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string
                bytes byte_buf unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum identifier ignored_any
            }
        }

        let legacy_v01_map = TestVal::Map(vec![
            ("crate_version", TestVal::Str("0.1.1")),
            ("rustc_version", TestVal::Str("rustc 1.89.0")),
            ("os_pretty_name", TestVal::Str("Ubuntu 24.04")),
            ("kernel_release", TestVal::Str("6.8.0")),
            (
                "env_health",
                TestVal::Map(vec![
                    ("xdg_session_type", TestVal::Str("wayland")),
                    ("wayland_display_set", TestVal::Bool(true)),
                    ("running_in_snap", TestVal::Bool(false)),
                    ("xdg_runtime_dir_valid", TestVal::Bool(true)),
                    ("dbus_session_bus_set", TestVal::Bool(true)),
                    ("dbus_session_bus_reachable", TestVal::Bool(true)),
                ]),
            ),
            (
                "pipewire",
                TestVal::Map(vec![
                    ("library_version", TestVal::Str("1.0.5")),
                    ("headers_version", TestVal::Str("1.0.5")),
                    ("daemon_socket_present", TestVal::Bool(true)),
                ]),
            ),
            ("dri_render_nodes", TestVal::EmptySeq),
            (
                "vaapi",
                TestVal::Map(vec![
                    ("available", TestVal::Bool(false)),
                    ("render_node", TestVal::None),
                    ("va_version", TestVal::None),
                    ("driver_vendor", TestVal::None),
                    ("vpp_supported", TestVal::Bool(false)),
                    ("h264_profiles", TestVal::EmptySeq),
                    ("h264_entrypoints", TestVal::EmptySeq),
                    ("rate_control_modes", TestVal::EmptySeq),
                    ("error", TestVal::None),
                ]),
            ),
            (
                "openh264",
                TestVal::Map(vec![
                    ("available", TestVal::Bool(false)),
                    ("library_name", TestVal::None),
                ]),
            ),
            (
                "x264",
                TestVal::Map(vec![
                    ("available", TestVal::Bool(false)),
                    ("library_name", TestVal::None),
                    ("api_build", TestVal::None),
                ]),
            ),
            ("status_notifier_watcher_available", TestVal::Bool(false)),
            (
                "wifi",
                TestVal::Map(vec![
                    ("has_wifi", TestVal::Bool(false)),
                    ("signal_dbm", TestVal::I32(0)),
                    ("link_quality", TestVal::I32(0)),
                    ("recommended_resolution", TestVal::Str("1080p")),
                ]),
            ),
            (
                "state_presence",
                TestVal::Map(vec![
                    ("credential_vault_present", TestVal::Bool(false)),
                    ("monitor_restore_token_present", TestVal::Bool(false)),
                    ("window_restore_token_present", TestVal::Bool(false)),
                    ("virtual_restore_token_present", TestVal::Bool(false)),
                ]),
            ),
        ]);

        let decoded =
            DoctorReport::deserialize(legacy_v01_map).expect("deserialize legacy v0.1.1 report");
        assert_eq!(decoded.crate_version, "0.1.1");
        assert_eq!(decoded.timing, TimingDiagnostics::default());
        assert_eq!(
            decoded.adaptive_bitrate,
            AdaptiveBitrateDiagnostics::default()
        );
        assert_eq!(decoded.audio_only, AudioOnlyDiagnostics::default());
        assert!(!decoded.audio_only.requires_wayland_portal);
        assert_eq!(decoded.nvenc, NvencProbeInfo::default());
        assert_eq!(decoded.inhibit_portal, InhibitPortalDiagnostics::default());
        assert_eq!(decoded.mpris, MprisDiagnostics::default());
        assert_eq!(
            decoded.security_posture,
            SecurityPostureDiagnostics::default()
        );
    }

    #[test]
    fn test_doctor_v03_security_posture_and_zero_mpris_track_title_or_filename_leaks() {
        use std::os::unix::fs::symlink;

        let dir = env::temp_dir().join(format!(
            "throwbeam_doctor_sec_posture_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");

        // 1. Strict 0600 vault & settings -> strict_0600 == true and path never appears in summary.
        let vault_path = dir.join("secret_alice_credentials.json");
        let settings_path = dir.join("secret_alice_settings.json");
        fs::write(&vault_path, "{}").expect("write vault");
        fs::write(&settings_path, "{}").expect("write settings");
        fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 vault");
        fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 settings");

        let strict = probe_security_posture_at(Some(&vault_path), Some(&settings_path));
        assert!(strict.credential_vault_present);
        assert_eq!(strict.credential_vault_mode.as_deref(), Some("0600"));
        assert!(strict.credential_vault_mode_0600);
        assert!(!strict.credential_vault_is_symlink);
        assert!(strict.settings_present);
        assert_eq!(strict.settings_mode.as_deref(), Some("0600"));
        assert!(strict.settings_mode_0600);
        assert!(!strict.summary.contains("secret_alice_credentials"));
        assert!(!strict.summary.contains("secret_alice_settings"));

        // 2. Loose 0644 vault triggers warning (strict_0600 == false).
        fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 vault");
        let loose = probe_security_posture_at(Some(&vault_path), Some(&settings_path));
        assert!(loose.credential_vault_present);
        assert_eq!(loose.credential_vault_mode.as_deref(), Some("0644"));
        assert!(!loose.credential_vault_mode_0600);
        assert!(loose.summary.contains("0644"));

        // 3. Symlink vault detected and flagged non-strict.
        let sym_vault = dir.join("symlink_vault.json");
        symlink(&vault_path, &sym_vault).expect("create vault symlink");
        let sym_posture = probe_security_posture_at(Some(&sym_vault), None);
        assert!(sym_posture.credential_vault_present);
        assert!(sym_posture.credential_vault_is_symlink);
        assert!(!sym_posture.credential_vault_mode_0600);
        assert!(sym_posture.summary.contains("symlink"));

        // 4. Verify MPRIS track titles, artists, albums, cover-art filenames, file:// URIs,
        //    and secrets are completely redacted by scrub_sensitive_text_with_context.
        let raw_with_mpris_secrets = "\
MPRIS event: xesam:title=\"Super Secret Unreleased Track\" xesam:artist=\"Private Artist\" xesam:album=\"Confidential Album\"
Artwork: mpris:artUrl=\"file:///tmp/private-cover-art-2026.jpg\" artUrl=file:///var/cache/secret_album.png
Inline URI: file:///media/music/2026-private-recording.flac
NowPlaying: now_playing_title=\"Medical Podcast Ep 4\" now_playing_artist=\"Dr. Jane\" now_playing_album=\"Private Feed\"
Token: restore_token=tok-very-secret-abc123
Key: client_ltsk_hex=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"";

        let scrubbed = scrub_sensitive_text_with_context(
            raw_with_mpris_secrets,
            Some("/home/alice"),
            Some("alice"),
            Some("studio-host"),
        );

        for leaked in [
            "Super Secret Unreleased Track",
            "Private Artist",
            "Confidential Album",
            "private-cover-art-2026.jpg",
            "secret_album.png",
            "2026-private-recording.flac",
            "Medical Podcast Ep 4",
            "Dr. Jane",
            "Private Feed",
            "tok-very-secret-abc123",
            "0123456789abcdef0123456789abcdef",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "scrubbed doctor output leaked '{leaked}':\n{scrubbed}"
            );
        }
        assert!(scrubbed.contains("<REDACTED_MEDIA_META>"));
        assert!(scrubbed.contains("<REDACTED_ART_URL>"));
        assert!(scrubbed.contains("<REDACTED_LOCAL_FILE_URI>"));
        assert!(scrubbed.contains("<REDACTED_PORTAL_TOKEN>"));
        assert!(scrubbed.contains("<REDACTED_ED25519_KEY>"));

        let _ = fs::remove_dir_all(&dir);
    }
}
