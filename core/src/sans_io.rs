// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure `sans-I/O` protocol trait ([`SansIoProtocol`]), I/O event enums, and injectable RNG sources.

use serde::{Deserialize, Serialize};

use crate::airplay2::srp::DeviceCredential;
use crate::airplay2::video::MirrorCipherMode;
use crate::error::CoreError;

/// Monotonic timestamp in nanoseconds, supplied by the I/O driver or deterministic test harness.
pub type TimestampNs = u64;

/// Injected CSPRNG source so protocol state machines never invoke OS entropy directly in tests.
pub trait RngSource {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CoreError>;
}

/// Default OS CSPRNG backed by `getrandom`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRng;

impl RngSource for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CoreError> {
        getrandom::getrandom(dest).map_err(|e| CoreError::Crypto(format!("OS CSPRNG failed: {e}")))
    }
}

/// Deterministic seeded PRNG (SplitMix64) for socketless protocol unit tests.
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl RngSource for DeterministicRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CoreError> {
        for chunk in dest.chunks_mut(8) {
            let val = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&val[..chunk.len()]);
        }
        Ok(())
    }
}

/// Logical transport channel managed by the I/O driver on behalf of a `sans-I/O` session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelId {
    ControlTcp,
    EventTcp,
    VideoTcp,
    TimingUdp,
    AudioDataUdp,
    AudioControlUdp,
}

/// Phase 1 Control `SETUP` timing protocol negotiation preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TimingProtocolPreference {
    /// Unprivileged `"timingProtocol": "NTP"` primary mode (`ChannelId::TimingUdp` `"timingPort"`,
    /// `0xD2 -> 0xD3` NTP timing responder, and `1 Hz` `0xD4` `TimeAnnounce`), with automatic
    /// fallback to `"timingProtocol": "PTP"` on the same RTSP session if the receiver rejects
    /// Phase 1 `"NTP"` with non-`200` (or reconnect fallback on firewalled NTP stall).
    #[default]
    NtpWithPtpFallback,
    /// Explicit `"timingProtocol": "PTP"` primary mode (`SupportsClockPortMatchingOverride: true`,
    /// `28`-byte `0xD7` `TimeAnnounce`, and defense-in-depth `OPTIONS *` clock discipline), with
    /// automatic fallback to `"timingProtocol": "NTP"` if the receiver lacks `FeatureSupportsPTP`
    /// or rejects/downgrades Phase 1 `"PTP"`.
    PtpWithNtpFallback,
    /// Strictly `"timingProtocol": "NTP"` without `"PTP"` fallback.
    NtpOnly,
    /// Strictly `"timingProtocol": "PTP"` without `"NTP"` fallback.
    PtpOnly,
}

/// Environment variable name overriding the default [`TimingProtocolPreference`].
///
/// Accepts case-insensitive values recognized by [`TimingProtocolPreference::parse_str`]
/// (`"auto"`/`"ntp"`, `"ptp"`, `"ntp-only"`, `"ptp-only"`).
pub const THROWBEAM_TIMING_PROTOCOL_ENV: &str = "THROWBEAM_TIMING_PROTOCOL";

impl TimingProtocolPreference {
    /// Parses a case-insensitive timing preference label (`"auto"`/`"ntp"`, `"ptp"`, `"ntp-only"`, `"ptp-only"`).
    pub fn parse_str(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" | "ntp" | "ntp-with-ptp-fallback" => Some(Self::NtpWithPtpFallback),
            "ptp" | "ptp-with-ntp-fallback" => Some(Self::PtpWithNtpFallback),
            "ntp-only" => Some(Self::NtpOnly),
            "ptp-only" => Some(Self::PtpOnly),
            _ => None,
        }
    }

    /// Resolves a timing protocol preference from an optional string value (such as an environment
    /// variable), defaulting to [`Self::NtpWithPtpFallback`] when unset, empty, or unrecognized.
    pub fn from_env_value(value: Option<&str>) -> Self {
        value
            .and_then(Self::parse_str)
            .unwrap_or(Self::NtpWithPtpFallback)
    }

    /// Reads [`THROWBEAM_TIMING_PROTOCOL_ENV`] (`THROWBEAM_TIMING_PROTOCOL`) from the process
    /// environment, defaulting to [`Self::NtpWithPtpFallback`] when unset or unrecognized.
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var(THROWBEAM_TIMING_PROTOCOL_ENV).ok().as_deref())
    }
}

/// Clock synchronization mode negotiated with the receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimingMode {
    /// Active unprivileged port-override PTP (`0xD7`, `28` bytes) negotiated via Phase 1
    /// `"timingProtocol": "PTP"` with `ClockID == 0` (`tvOS 27.2+` empty `timingPeerList` until/unless
    /// the receiver supplies a non-zero `ClockID`).
    Ptp,
    /// Confirmed PTP (`0xD7`, `28` bytes) with a non-zero receiver `ClockID`.
    PtpConfirmed,
    /// Primary unprivileged NTP (`0xD2 -> 0xD3` on `TimingUdp` + `0xD4` `20`-byte `TimeAnnounce`) mode.
    Ntp,
    /// Automatic fallback to NTP (`0xD4`, `20` bytes) when Phase 1 `"timingProtocol": "PTP"`
    /// was tried first, rejected with non-`200`, and succeeded on `"timingProtocol": "NTP"` retry.
    NtpFallback,
}

/// Inbound events and bytes delivered by the I/O driver to a [`SansIoProtocol`] state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolInput<'a> {
    /// Underlying TCP socket connected.
    TcpConnected {
        channel: ChannelId,
        local_ip: Option<[u8; 4]>,
    },
    /// Underlying UDP socket bound with its assigned local port.
    UdpBound { channel: ChannelId, local_port: u16 },
    /// Inbound TCP bytes received from the receiver.
    TcpBytes { channel: ChannelId, data: &'a [u8] },
    /// Inbound UDP datagram received (e.g., `0xD2` NTP timing probe on `TimingUdp` / `AudioControlUdp`
    /// or NACK `0xD5`/`0xCD` on `AudioControlUdp`), carrying the peer's UDP `src_port`.
    UdpDatagram {
        channel: ChannelId,
        src_port: u16,
        data: &'a [u8],
    },
    /// Remote closed or reset a TCP socket (used during `streamType = 110` cipher probing).
    TcpClosed { channel: ChannelId },
    /// Caller supplies an interactive 4-digit PIN after [`SessionEvent::PinRequired`].
    UserPin(String),
    /// Enqueue an encoded H.264 video frame (`avcC` or Annex-B) for `streamType = 110` framing.
    EnqueueVideoFrame {
        payload: &'a [u8],
        is_keyframe: bool,
        pts_ns: u64,
        width: u32,
        height: u32,
    },
    /// Enqueue an audio frame (PCM S16LE 1408B or pre-encoded ALAC) for `streamType = 96` framing.
    EnqueueAudioFrame {
        payload: &'a [u8],
        is_pcm_s16le: bool,
    },
    /// Initiate graceful Dual `TEARDOWN`.
    RequestTeardown,
}

/// Outbound I/O actions and high-level events emitted by a [`SansIoProtocol`] state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolOutput {
    ConnectTcp {
        channel: ChannelId,
        port: u16,
    },
    BindUdp {
        channel: ChannelId,
    },
    SendTcp {
        channel: ChannelId,
        bytes: Vec<u8>,
    },
    SendUdp {
        channel: ChannelId,
        port: u16,
        bytes: Vec<u8>,
    },
    CloseChannel {
        channel: ChannelId,
    },
    Event(SessionEvent),
}

/// Authentication mode established for an AirPlay 2 session.
///
/// Exposed via [`SessionEvent::AuthModeEstablished`] and [`crate::AirPlay2Session::auth_mode`] so
/// UI/CLI layers can render explicit Verified vs Unverified trust indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SessionAuthMode {
    /// Authenticated via HAP `Pair-Verify` (`V1`–`V4`) with a pinned long-term Ed25519 receiver key.
    VerifiedEd25519,
    /// Unauthenticated HomeKit transient `Pair-Setup` (`PIN = "3939"`, `M1`–`M4`) with no receiver
    /// identity verification (vulnerable to active LAN MitM on untrusted networks).
    TransientPin3939,
}

impl SessionAuthMode {
    /// Returns `true` when the receiver identity was cryptographically verified via Ed25519 `Pair-Verify`.
    #[inline]
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::VerifiedEd25519)
    }

    /// Returns `true` when the session used unauthenticated transient PIN `"3939"`.
    #[inline]
    pub const fn is_unauthenticated_transient(self) -> bool {
        matches!(self, Self::TransientPin3939)
    }

    /// Human-readable trust badge label suitable for CLI/GUI display.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::VerifiedEd25519 => "Verified (Ed25519)",
            Self::TransientPin3939 => "Unverified (Transient PIN 3939)",
        }
    }
}

/// High-level session lifecycle notifications emitted via [`ProtocolOutput::Event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    PinRequired,
    Paired(DeviceCredential),
    /// Emitted as soon as HAP authentication completes and enters encrypted RTSP signaling,
    /// distinguishing verified Ed25519 `Pair-Verify` from unverified transient PIN `3939`.
    AuthModeEstablished(SessionAuthMode),
    TimingNegotiated {
        mode: TimingMode,
        clock_id: u64,
    },
    StreamingReady {
        video_cipher: MirrorCipherMode,
        event_port: u16,
        audio_data_port: u16,
        audio_control_port: u16,
        video_data_port: u16,
    },
    Torndown,
}

/// Strict `sans-I/O` protocol state machine interface.
pub trait SansIoProtocol {
    fn handle_input(
        &mut self,
        now_ns: TimestampNs,
        input: ProtocolInput<'_>,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError>;

    fn poll_output(&mut self) -> Option<ProtocolOutput>;

    /// Next deadline (absolute monotonic [`TimestampNs`]) when `handle_timeout` must be invoked.
    fn poll_timeout(&self) -> Option<TimestampNs>;

    fn handle_timeout(
        &mut self,
        now_ns: TimestampNs,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deterministic_rng_is_reproducible_and_distinct() {
        let mut a = DeterministicRng::new(0xDEAD_BEEF_1234_5678);
        let mut b = DeterministicRng::new(0xDEAD_BEEF_1234_5678);
        let mut c = DeterministicRng::new(0x0102_0304_0506_0708);

        let mut buf_a = [0u8; 37];
        let mut buf_b = [0u8; 37];
        let mut buf_c = [0u8; 37];

        a.fill_bytes(&mut buf_a).expect("fill a");
        b.fill_bytes(&mut buf_b).expect("fill b");
        c.fill_bytes(&mut buf_c).expect("fill c");

        assert_eq!(buf_a, buf_b);
        assert_ne!(buf_a, buf_c);
    }

    #[test]
    fn test_timing_protocol_preference_parse_and_env() {
        assert_eq!(
            TimingProtocolPreference::default(),
            TimingProtocolPreference::NtpWithPtpFallback
        );
        assert_eq!(
            TimingProtocolPreference::parse_str("auto"),
            Some(TimingProtocolPreference::NtpWithPtpFallback)
        );
        assert_eq!(
            TimingProtocolPreference::parse_str(" NTP "),
            Some(TimingProtocolPreference::NtpWithPtpFallback)
        );
        assert_eq!(
            TimingProtocolPreference::parse_str("ntp-with-ptp-fallback"),
            Some(TimingProtocolPreference::NtpWithPtpFallback)
        );
        assert_eq!(
            TimingProtocolPreference::parse_str("PTP"),
            Some(TimingProtocolPreference::PtpWithNtpFallback)
        );
        assert_eq!(
            TimingProtocolPreference::parse_str("ptp-with-ntp-fallback"),
            Some(TimingProtocolPreference::PtpWithNtpFallback)
        );
        assert_eq!(
            TimingProtocolPreference::parse_str("ntp-only"),
            Some(TimingProtocolPreference::NtpOnly)
        );
        assert_eq!(
            TimingProtocolPreference::parse_str("  PTP-ONLY\n"),
            Some(TimingProtocolPreference::PtpOnly)
        );
        assert_eq!(TimingProtocolPreference::parse_str(""), None);
        assert_eq!(TimingProtocolPreference::parse_str("invalid"), None);

        assert_eq!(
            TimingProtocolPreference::from_env_value(None),
            TimingProtocolPreference::NtpWithPtpFallback
        );
        assert_eq!(
            TimingProtocolPreference::from_env_value(Some("bogus")),
            TimingProtocolPreference::NtpWithPtpFallback
        );
        assert_eq!(
            TimingProtocolPreference::from_env_value(Some("ntp")),
            TimingProtocolPreference::NtpWithPtpFallback
        );
        assert_eq!(
            TimingProtocolPreference::from_env_value(Some("ptp")),
            TimingProtocolPreference::PtpWithNtpFallback
        );
        assert_eq!(
            TimingProtocolPreference::from_env_value(Some("ptp-only")),
            TimingProtocolPreference::PtpOnly
        );

        struct EnvRestoreGuard(Option<String>);
        impl Drop for EnvRestoreGuard {
            fn drop(&mut self) {
                match self.0.as_deref() {
                    Some(prev) => std::env::set_var(THROWBEAM_TIMING_PROTOCOL_ENV, prev),
                    None => std::env::remove_var(THROWBEAM_TIMING_PROTOCOL_ENV),
                }
            }
        }

        let _guard = EnvRestoreGuard(std::env::var(THROWBEAM_TIMING_PROTOCOL_ENV).ok());

        std::env::remove_var(THROWBEAM_TIMING_PROTOCOL_ENV);
        assert_eq!(
            TimingProtocolPreference::from_env(),
            TimingProtocolPreference::NtpWithPtpFallback
        );

        std::env::set_var(THROWBEAM_TIMING_PROTOCOL_ENV, "ntp");
        assert_eq!(
            TimingProtocolPreference::from_env(),
            TimingProtocolPreference::NtpWithPtpFallback
        );

        std::env::set_var(THROWBEAM_TIMING_PROTOCOL_ENV, "ptp");
        assert_eq!(
            TimingProtocolPreference::from_env(),
            TimingProtocolPreference::PtpWithNtpFallback
        );

        std::env::set_var(THROWBEAM_TIMING_PROTOCOL_ENV, "NTP-ONLY");
        assert_eq!(
            TimingProtocolPreference::from_env(),
            TimingProtocolPreference::NtpOnly
        );

        std::env::set_var(THROWBEAM_TIMING_PROTOCOL_ENV, "unrecognized-mode");
        assert_eq!(
            TimingProtocolPreference::from_env(),
            TimingProtocolPreference::NtpWithPtpFallback
        );
    }
}
