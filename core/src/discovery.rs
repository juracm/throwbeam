// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Receiver discovery via RFC 6762 mDNS multicast (`_airplay._tcp` / `_raop._tcp`) and
//! Direct-IP Travel Mode `GET /info` binary-plist probing.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::airplay2::audio::{
    RealtimeAudioFormat, AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
    AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO,
};
use crate::airplay2::http::HttpMessage;
use crate::bplist::{parse_bplist, BplistValue};
use crate::error::CoreError;
use crate::hex::{decode_hex_vec, encode_hex};

/// Standard AirPlay 2 RTSP / HTTP control port.
pub const DEFAULT_AIRPLAY_PORT: u16 = 7000;

/// Standard RFC 6762 IPv4 mDNS multicast group (`224.0.0.251:5353`).
pub const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
/// RFC 6762 §17 maximum mDNS message receive buffer size (`9000` bytes).
pub const MDNS_RECV_BUF_BYTES: usize = 9000;
/// RFC 1035 §2.3.4 maximum wire-format DNS domain name length (octets, including terminating NUL).
const MAX_DNS_WIRE_NAME_BYTES: usize = 255;
/// RFC 1035 §2.3.4 maximum single DNS label length (octets).
const MAX_DNS_LABEL_BYTES: usize = 63;
/// Maximum number of DNS questions parsed from a single inbound mDNS response packet.
const MAX_MDNS_QUESTIONS_PER_PACKET: usize = 64;
/// Maximum number of DNS resource records processed from a single inbound mDNS response packet.
const MAX_MDNS_RECORDS_PER_PACKET: usize = 128;
/// Maximum number of distinct AirPlay/RAOP service instances retained in [`MdnsRecordCache`].
const MAX_MDNS_CACHED_INSTANCES: usize = 256;
/// Maximum number of distinct hostnames retained in each of the `A` and `AAAA` caches.
const MAX_MDNS_CACHED_HOSTS: usize = 256;
/// Maximum number of TXT entries retained per cached mDNS instance.
const MAX_MDNS_TXT_ENTRIES_PER_INSTANCE: usize = 64;
/// Maximum total UTF-8 byte length of TXT entries retained per cached mDNS instance (4 KiB).
const MAX_MDNS_TXT_BYTES_PER_INSTANCE: usize = 4 * 1024;
/// Maximum initial body buffer pre-allocation for Direct-IP `GET /info` responses (16 KiB).
const DIRECT_IP_BODY_INITIAL_CAP_BYTES: usize = 16 * 1024;
/// Delay before a single `QM` query retransmission (past RFC 6762 §6.2 1 s suppression).
pub(crate) const MDNS_RETRANSMIT_DELAY: Duration = Duration::from_millis(1100);
/// Minimum browse timeout required to schedule a second `QM` query retransmission.
pub(crate) const MDNS_RETRANSMIT_MIN_TIMEOUT: Duration = Duration::from_millis(1600);
/// Maximum Unicode scalar value length enforced on sanitized receiver display/host names.
pub const MAX_SANITIZED_DEVICE_NAME_CHARS: usize = 128;

#[inline]
fn is_unicode_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Sanitizes untrusted peer text (mDNS names, `GET /info` fields, DMAP strings) for safe terminal,
/// log, and UI rendering:
/// - Strips ANSI CSI (`ESC [` / `0x9B`), OSC (`ESC ] ... BEL/ST`), and DCS/SOS/PM/APC sequences,
/// - Strips all C0/C1 control characters and DEL (`0x7F`),
/// - Strips Unicode BiDi overrides, isolates, and directional marks (`U+061C`, `U+200E..=U+200F`,
///   `U+202A..=U+202E`, `U+2066..=U+2069`),
/// - Collapses runs of whitespace (`' '`, `\t`, `\r`, `\n`, Unicode whitespace) to a single `' '`
///   and trims leading/trailing whitespace,
/// - Caps output strictly to `<= max_chars` Unicode scalar values.
pub fn sanitize_untrusted_text(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 || raw.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut chars = raw.chars().peekable();
    let mut char_count = 0usize;
    let mut pending_space = false;

    while let Some(ch) = chars.next() {
        // Strip ANSI/ECMA-48 escape sequences (`ESC [`, `ESC ]`, `ESC P/X/^/_`, bare `ESC`, 8-bit CSI `0x9B`).
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    while let Some(&c) = chars.peek() {
                        if ('\x20'..='\x3F').contains(&c) {
                            let _ = chars.next();
                        } else {
                            if ('\x40'..='\x7E').contains(&c) {
                                let _ = chars.next();
                            }
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\u{009B}' {
            while let Some(&c) = chars.peek() {
                if ('\x20'..='\x3F').contains(&c) {
                    let _ = chars.next();
                } else {
                    if ('\x40'..='\x7E').contains(&c) {
                        let _ = chars.next();
                    }
                    break;
                }
            }
            continue;
        }

        if is_unicode_bidi_control(ch) || ('\u{0080}'..='\u{009F}').contains(&ch) {
            continue;
        }
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }
        if ch.is_control() {
            continue;
        }

        if pending_space && !out.is_empty() {
            if char_count.saturating_add(2) > max_chars {
                break;
            }
            out.push(' ');
            char_count += 1;
            pending_space = false;
        } else {
            pending_space = false;
        }

        if char_count >= max_chars {
            break;
        }
        out.push(ch);
        char_count += 1;
    }

    out
}

/// Sanitizes an untrusted receiver device or host name (capped to [`MAX_SANITIZED_DEVICE_NAME_CHARS`]
/// = `128` Unicode scalar values).
pub fn sanitize_device_name(raw: &str) -> String {
    sanitize_untrusted_text(raw, MAX_SANITIZED_DEVICE_NAME_CHARS)
}

fn host_stem_fallback(sanitized_host: &str) -> Option<String> {
    if is_placeholder_host_name(sanitized_host) {
        return None;
    }
    let trimmed = sanitized_host.trim().trim_end_matches('.');
    let stem = if trimmed.len() > ".local".len()
        && trimmed[trimmed.len() - ".local".len()..].eq_ignore_ascii_case(".local")
    {
        trimmed[..trimmed.len() - ".local".len()].trim()
    } else {
        trimmed
    };
    let clean = sanitize_device_name(stem);
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Network scope classification for Direct-IP Travel Mode probe targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DirectIpScope {
    /// Private LAN unicast address (RFC 1918 `10/8`, `172.16/12`, `192.168/16`, RFC 6598 CGNAT
    /// `100.64/10`, or IPv6 ULA `fc00::/7` excluding cloud metadata `fd00:ec2::254`).
    LanPrivate,
    /// Link-local address (`169.254.0.0/16` excluding cloud metadata `169.254.169.254`, or IPv6 `fe80::/10`).
    LinkLocal,
    /// Host loopback (`127.0.0.0/8` or `::1`).
    Loopback,
    /// Cloud instance metadata service endpoint (`169.254.169.254`, `::ffff:169.254.169.254`,
    /// or `fd00:ec2::254`) — always rejected outright regardless of policy flags.
    CloudMetadata,
    /// Public Internet, unspecified, multicast, or other non-LAN routable address.
    PublicNonLan,
}

impl DirectIpScope {
    /// Returns `true` when the address is a safe local/LAN target (`LanPrivate`, `LinkLocal`, `Loopback`).
    #[inline]
    pub const fn is_lan_or_local(self) -> bool {
        matches!(self, Self::LanPrivate | Self::LinkLocal | Self::Loopback)
    }

    /// Returns `true` when the address targets a cloud instance metadata endpoint (`169.254.169.254`).
    #[inline]
    pub const fn is_cloud_metadata(self) -> bool {
        matches!(self, Self::CloudMetadata)
    }

    /// Returns `true` when the address requires explicit `allow_non_lan = true` opt-in.
    #[inline]
    pub const fn requires_explicit_non_lan_opt_in(self) -> bool {
        matches!(self, Self::PublicNonLan)
    }
}

#[inline]
fn canonicalize_direct_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Classifies an [`IpAddr`] into a [`DirectIpScope`], canonicalizing IPv4-mapped IPv6 addresses
/// (`::ffff:a.b.c.d`) so mapped addresses cannot bypass cloud-metadata or non-LAN checks.
pub fn classify_direct_ip(ip: IpAddr) -> DirectIpScope {
    let canonical = canonicalize_direct_ip(ip);

    match canonical {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if octets == [169, 254, 169, 254] {
                DirectIpScope::CloudMetadata
            } else if v4.is_loopback() {
                DirectIpScope::Loopback
            } else if v4.is_link_local() {
                DirectIpScope::LinkLocal
            } else if v4.is_private() || (octets[0] == 100 && (octets[1] & 0xC0) == 64) {
                DirectIpScope::LanPrivate
            } else {
                DirectIpScope::PublicNonLan
            }
        }
        IpAddr::V6(v6) => {
            if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                DirectIpScope::CloudMetadata
            } else if v6.is_loopback() {
                DirectIpScope::Loopback
            } else if is_ipv6_unicast_link_local(v6) {
                DirectIpScope::LinkLocal
            } else if (v6.segments()[0] & 0xfe00) == 0xfc00 {
                DirectIpScope::LanPrivate
            } else {
                DirectIpScope::PublicNonLan
            }
        }
    }
}

/// Validates a Direct-IP target address against ThrowBeam's SSRF / non-LAN guardrails:
/// - Canonicalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) first so mapped syntax cannot bypass checks.
/// - Unconditionally rejects unspecified (`0.0.0.0` / `::` / `::ffff:0.0.0.0`), multicast,
///   IPv4 broadcast (`255.255.255.255` / `::ffff:255.255.255.255`), and cloud metadata
///   (`169.254.169.254` / `::ffff:169.254.169.254` / `fd00:ec2::254`) endpoints, even when
///   `allow_non_lan == true`.
/// - Rejects [`DirectIpScope::PublicNonLan`] addresses unless `allow_non_lan == true`.
pub fn validate_direct_ip_target(
    ip: IpAddr,
    allow_non_lan: bool,
) -> Result<DirectIpScope, CoreError> {
    let canonical = canonicalize_direct_ip(ip);
    let is_broadcast = matches!(canonical, IpAddr::V4(v4) if v4.is_broadcast());
    if canonical.is_unspecified() || canonical.is_multicast() || is_broadcast {
        return Err(CoreError::InvalidArgument(format!(
            "refusing Direct-IP probe to unspecified, multicast, or broadcast target '{ip}'"
        )));
    }
    let scope = classify_direct_ip(canonical);
    match scope {
        DirectIpScope::CloudMetadata => Err(CoreError::InvalidArgument(format!(
            "refusing Direct-IP probe to cloud metadata endpoint '{ip}'"
        ))),
        DirectIpScope::PublicNonLan if !allow_non_lan => Err(CoreError::InvalidArgument(format!(
            "refusing Direct-IP probe to non-LAN/public target '{ip}' (explicit allow_non_lan opt-in required)"
        ))),
        _ => Ok(scope),
    }
}

/// Normalizes a Direct-IP target string by appending `DEFAULT_AIRPLAY_PORT` (`7000`) when no port
/// is specified, properly bracketing bare IPv6 literals.
pub(crate) fn normalize_direct_ip_addr(addr_str: &str) -> String {
    let trimmed = addr_str.trim();
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        format!("[{trimmed}]:{DEFAULT_AIRPLAY_PORT}")
    } else if trimmed.contains(':') {
        trimmed.to_string()
    } else {
        format!("{trimmed}:{DEFAULT_AIRPLAY_PORT}")
    }
}

/// Parsed 64-bit AirPlay 2 receiver capability bitmask (`features` / `ft`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirPlayFeatures(pub u64);

impl AirPlayFeatures {
    pub const VIDEO: u64 = 1 << 0;
    pub const PHOTO: u64 = 1 << 1;
    pub const VIDEO_PROTECTED: u64 = 1 << 2;
    /// Mandatory for H.264/HEVC Screen Mirroring (`streamType = 110`).
    pub const SCREEN_MIRRORING: u64 = 1 << 7;
    /// Audio streaming supported (`streamType = 96`).
    pub const AUDIO: u64 = 1 << 9;
    /// RFC 2198 Redundant Audio (`PT = 97` / `0x61`) supported.
    pub const AUDIO_REDUNDANT: u64 = 1 << 11;
    /// Apple Lossless (ALAC) 44.1 kHz / 16-bit / 352-sample frames supported.
    pub const AUDIO_ALAC: u64 = 1 << 18;
    /// AAC-ELD audio format supported.
    pub const AUDIO_AAC_ELD: u64 = 1 << 19;
    /// Mandatory HomeKit HAP CoreUtils SRP-6a + X25519 Pairing.
    pub const SUPPORTS_COREUTILS_PAIRING: u64 = 1 << 38;
    /// AirPlay 2 buffered audio (`streamType = 103`, common on HomePod and AirPlay 2 speakers).
    pub const SUPPORTS_BUFFERED_AUDIO: u64 = 1 << 40;
    /// IEEE 1588 / AirPlay 2 PTP nanosecond timeline synchronization.
    pub const SUPPORTS_PTP: u64 = 1 << 41;
    /// Multi-screen / HEVC screen stream extensions.
    pub const SUPPORTS_SCREEN_MULTI_HEVC: u64 = 1 << 42;
    /// HomeKit pairing and access control extensions.
    pub const SUPPORTS_HK_PAIRING: u64 = 1 << 46;
    /// HomeKit HAP transient pairing (`PIN = "3939"`, `TLVFlags = 0x10`).
    pub const SUPPORTS_TRANSIENT_PAIRING: u64 = 1 << 48;

    /// Parses an AirPlay `features` string into a 64-bit bitmask.
    ///
    /// Supports:
    /// 1. Split 32-bit hex words: `"0x4A7FDFD5,0x3C177FDE"` (`low32,high32` -> `(high << 32) | low`)
    /// 2. Single 64-bit hex integer: `"0x3c177fde4a7fdfd5"` or `"0x4A7FDFD5"`
    /// 3. Decimal integer: `"4330070159449382869"`
    ///
    /// # Examples
    ///
    /// ```rust
    /// # fn main() -> Result<(), throwbeam_core::CoreError> {
    /// use throwbeam_core::AirPlayFeatures;
    ///
    /// let split = AirPlayFeatures::parse("0x4A7FDFD5,0x3C177FDE")?;
    /// let single = AirPlayFeatures::parse("0x3c177fde4a7fdfd5")?;
    /// let decimal = AirPlayFeatures::parse("4330070159449382869")?;
    ///
    /// assert_eq!(split, single);
    /// assert_eq!(split, decimal);
    /// assert_eq!(split.bits(), 0x3C17_7FDE_4A7F_DFD5);
    /// assert!(split.supports_screen_mirroring());
    /// assert!(split.supports_audio());
    /// assert!(split.supports_alac());
    /// assert!(split.supports_coreutils_pairing());
    /// assert!(split.supports_ptp());
    /// # Ok(())
    /// # }
    /// ```
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(Self(0));
        }

        if let Some((low_raw, high_raw)) = s.split_once(',') {
            if high_raw.contains(',') {
                return Err(CoreError::ProtocolParse(format!(
                    "invalid split features string '{s}': more than 2 words"
                )));
            }
            let low_trimmed = low_raw.trim();
            let high_trimmed = high_raw.trim();
            if low_trimmed.is_empty() && high_trimmed.is_empty() {
                return Err(CoreError::ProtocolParse(format!(
                    "invalid empty split features string '{s}'"
                )));
            }

            let low = if low_trimmed.is_empty() {
                0u64
            } else {
                parse_feature_half_word(low_trimmed, "low")?
            };
            let high = if high_trimmed.is_empty() {
                0u64
            } else {
                parse_feature_half_word(high_trimmed, "high")?
            };

            return Ok(Self((high << 32) | (low & 0xFFFF_FFFF)));
        }

        if let Some(hex_body) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            let clean = hex_body.trim();
            if clean.is_empty() {
                return Err(CoreError::ProtocolParse(format!(
                    "failed to parse empty hex features '{s}'"
                )));
            }
            let val = u64::from_str_radix(clean, 16).map_err(|e| {
                CoreError::ProtocolParse(format!("failed to parse hex features '{s}': {e}"))
            })?;
            return Ok(Self(val));
        }

        if let Ok(val) = s.parse::<u64>() {
            return Ok(Self(val));
        }

        let val_hex = u64::from_str_radix(s, 16).map_err(|e| {
            CoreError::ProtocolParse(format!("failed to parse features '{s}': {e}"))
        })?;
        Ok(Self(val_hex))
    }

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn has(self, mask: u64) -> bool {
        (self.0 & mask) != 0
    }

    #[inline]
    pub const fn supports_screen_mirroring(self) -> bool {
        self.has(Self::SCREEN_MIRRORING)
    }

    #[inline]
    pub const fn supports_audio(self) -> bool {
        self.has(Self::AUDIO)
    }

    #[inline]
    pub const fn supports_redundant_audio(self) -> bool {
        self.has(Self::AUDIO_REDUNDANT)
    }

    #[inline]
    pub const fn supports_alac(self) -> bool {
        self.has(Self::AUDIO_ALAC)
    }

    #[inline]
    pub const fn supports_aac_eld(self) -> bool {
        self.has(Self::AUDIO_AAC_ELD)
    }

    #[inline]
    pub const fn supports_coreutils_pairing(self) -> bool {
        self.has(Self::SUPPORTS_COREUTILS_PAIRING)
    }

    #[inline]
    pub const fn supports_buffered_audio(self) -> bool {
        self.has(Self::SUPPORTS_BUFFERED_AUDIO)
    }

    #[inline]
    pub const fn supports_ptp(self) -> bool {
        self.has(Self::SUPPORTS_PTP)
    }

    #[inline]
    pub const fn supports_screen_multi_hevc(self) -> bool {
        self.has(Self::SUPPORTS_SCREEN_MULTI_HEVC)
    }

    #[inline]
    pub const fn supports_hk_pairing(self) -> bool {
        self.has(Self::SUPPORTS_HK_PAIRING)
    }

    #[inline]
    pub const fn supports_transient_pairing(self) -> bool {
        self.has(Self::SUPPORTS_TRANSIENT_PAIRING)
    }

    /// Returns `true` when any AirPlay audio streaming capability bit is advertised
    /// (`AUDIO`, `AUDIO_ALAC`, `AUDIO_AAC_ELD`, or `SUPPORTS_BUFFERED_AUDIO`).
    #[inline]
    pub const fn supports_any_audio(self) -> bool {
        self.supports_audio()
            || self.supports_alac()
            || self.supports_aac_eld()
            || self.supports_buffered_audio()
    }

    /// Returns `true` when audio capability is advertised without `SCREEN_MIRRORING` (bit 7).
    #[inline]
    pub const fn is_audio_only(self) -> bool {
        !self.supports_screen_mirroring() && self.supports_any_audio()
    }
}

/// High-level AirPlay 2 receiver capability classification derived from feature flags,
/// audio capabilities, and device model metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReceiverKind {
    /// Receiver supports both screen mirroring (`SCREEN_MIRRORING` bit 7) and audio streaming.
    DisplayAndAudio,
    /// Audio-only AirPlay 2 speaker / AVR (e.g., HomePod, Sonos, Denon) advertising audio
    /// streaming without `SCREEN_MIRRORING`.
    AudioOnly,
    /// Unsupported receiver (e.g., macOS AirPlay Receiver or incomplete stub with neither
    /// mirroring nor audio capability).
    Unsupported,
}

impl ReceiverKind {
    /// Returns `true` if this receiver supports screen mirroring video (`streamType = 110`).
    #[inline]
    pub const fn supports_video(self) -> bool {
        matches!(self, Self::DisplayAndAudio)
    }

    /// Returns `true` if this receiver supports realtime audio streaming (`streamType = 96`).
    #[inline]
    pub const fn supports_audio(self) -> bool {
        matches!(self, Self::DisplayAndAudio | Self::AudioOnly)
    }

    /// Returns `true` if this receiver is strictly an audio-only endpoint (no video mirroring).
    #[inline]
    pub const fn is_audio_only(self) -> bool {
        matches!(self, Self::AudioOnly)
    }

    /// Returns `true` if ThrowBeam can cast to this receiver (either `DisplayAndAudio` or `AudioOnly`).
    #[inline]
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::DisplayAndAudio | Self::AudioOnly)
    }

    /// Human-readable capability label without trademarked terms.
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DisplayAndAudio => "Display + Audio",
            Self::AudioOnly => "Audio Only",
            Self::Unsupported => "Unsupported",
        }
    }
}

/// Parsed 32-bit AirPlay 2 receiver status flags (`flags` / `sf` / `statusFlags`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirPlayStatusFlags(pub u32);

impl AirPlayStatusFlags {
    pub const AUDIO_CABLE_ATTACHED: u32 = 1 << 2;
    pub const PIN_REQUIRED: u32 = 1 << 3;
    pub const ONE_TIME_PAIRING_REQUIRED: u32 = 1 << 9;
    pub const DEVICE_WAS_SETUP_FOR_HK: u32 = 1 << 10;
    pub const RECEIVER_SESSION_ACTIVE: u32 = 1 << 17;

    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(Self(0));
        }

        if let Some(hex_body) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            let val = u64::from_str_radix(hex_body.trim(), 16).map_err(|e| {
                CoreError::ProtocolParse(format!("failed to parse hex statusFlags '{s}': {e}"))
            })?;
            return Ok(Self(val as u32));
        }

        if let Ok(val) = s.parse::<u64>() {
            return Ok(Self(val as u32));
        }

        let val_hex = u64::from_str_radix(s, 16).map_err(|e| {
            CoreError::ProtocolParse(format!("failed to parse statusFlags '{s}': {e}"))
        })?;
        Ok(Self(val_hex as u32))
    }

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn has(self, mask: u32) -> bool {
        (self.0 & mask) != 0
    }

    #[inline]
    pub const fn requires_pairing(self) -> bool {
        self.has(Self::PIN_REQUIRED) || self.has(Self::ONE_TIME_PAIRING_REQUIRED)
    }

    #[inline]
    pub const fn is_session_active(self) -> bool {
        self.has(Self::RECEIVER_SESSION_ACTIVE)
    }
}

/// Mechanism through which the receiver was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoverySource {
    /// Discovered via multicast DNS (`_airplay._tcp.local.` / `_raop._tcp.local.`).
    MdnsMulticast,
    /// Discovered via Direct-IP Travel Mode unicast `GET /info` binary plist probe.
    DirectIpGetInfo,
}

/// Discovered AirPlay 2 receiver metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDevice {
    /// Hardware MAC address (`"02:AA:BB:CC:DD:01"`).
    pub id: String,
    /// User-facing friendly name (`"Living Room"`).
    pub name: String,
    /// mDNS hostname (`"Apple-TV.local"`).
    pub host_name: String,
    /// Resolved IPv4/IPv6 address.
    pub ip: IpAddr,
    /// AirPlay RTSP control port (default `7000`).
    pub port: u16,
    /// Receiver model identifier (`"AppleTV11,1"`).
    pub model: String,
    /// 64-bit capability bitmask.
    pub features: AirPlayFeatures,
    /// 32-bit status flags.
    pub status_flags: AirPlayStatusFlags,
    /// Receiver 32-byte Ed25519 public key (64-char hex from TXT `pk` or `/info`).
    pub public_key_hex: Option<String>,
    /// Pairing UUID (`pi`).
    pub pairing_id: Option<String>,
    /// AirPlay server protocol version (`srcvers` / `sourceVersion`).
    pub source_version: Option<String>,
    /// Reported native display resolution (`width x height @ refreshRate`).
    pub max_display_mode: Option<(u32, u32, u32)>,
    /// Whether the receiver advertised `keepAliveSendStatsAsBody = true` in `GET /info`
    /// (e.g., `AppleTV11,1` running `tvOS 27.2`), requiring binary-plist bodies on 2s `/feedback`.
    #[serde(default)]
    pub keep_alive_send_stats_as_body: bool,
    /// Combined `AirPlayAudioFormat` capability bitmask parsed from `GET /info` (`audioFormats`
    /// for `type = 96/100/102` and/or `supportedFormats`). `0` when only mDNS TXT was observed.
    #[serde(default)]
    pub realtime_audio_formats: u64,
    /// Discovery mechanism (`MdnsMulticast` or `DirectIpGetInfo`).
    pub discovery_source: DiscoverySource,
}

impl DiscoveredDevice {
    /// Parses mDNS service instance and TXT key-value attributes into a [`DiscoveredDevice`].
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::net::{IpAddr, Ipv4Addr};
    /// use throwbeam_core::DiscoveredDevice;
    ///
    /// let txts = vec![
    ///     "deviceid=02:AA:BB:CC:DD:01".to_string(),
    ///     "features=0x4A7FDFD5,0x3C177FDE".to_string(),
    ///     "flags=0x208".to_string(),
    ///     "model=AppleTV11,1".to_string(),
    /// ];
    /// let dev = DiscoveredDevice::from_txt(
    ///     "02AABBCCDD01@Living\\ Room",
    ///     Some("Living-Room.local."),
    ///     IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
    ///     7000,
    ///     &txts,
    /// );
    ///
    /// assert_eq!(dev.id, "02:AA:BB:CC:DD:01");
    /// assert_eq!(dev.name, "Living Room");
    /// assert_eq!(dev.host_name, "Living-Room.local");
    /// assert!(dev.can_screen_mirror());
    /// assert!(dev.requires_pairing());
    /// ```
    pub fn from_txt(
        instance_name: &str,
        host_name: Option<&str>,
        ip: IpAddr,
        port: u16,
        txt_entries: &[String],
    ) -> Self {
        let mut txt_map = BTreeMap::new();
        for entry in txt_entries {
            if let Some((k, v)) = entry.split_once('=') {
                txt_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            } else {
                txt_map.insert(entry.trim().to_ascii_lowercase(), String::new());
            }
        }

        let mut device_id = txt_map
            .get("deviceid")
            .or_else(|| txt_map.get("id"))
            .map(|s| normalize_device_id_str(s))
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
        let clean_name = instance_name
            .replace(r"\@", "@")
            .replace(r"\ ", " ")
            .replace(r"\\", r"\");
        let mut friendly_name = clean_name.clone();

        // Normalize RAOP instance name format: <12-hex-MAC>@<Friendly Name>
        if let Some((raw_mac_part, after_at)) = clean_name.split_once('@') {
            let raw_mac = raw_mac_part.trim_end_matches('\\');
            friendly_name = after_at.to_string();
            if device_id.is_empty() {
                device_id = normalize_device_id_str(raw_mac);
            }
        }

        if device_id.is_empty() {
            device_id = sanitize_device_name(&clean_name);
        } else if !is_mac_device_id(&device_id) {
            device_id = sanitize_device_name(&device_id);
        }
        let sanitized_host = host_name
            .map(|h| sanitize_device_name(h.trim_end_matches('.')))
            .filter(|h| !h.is_empty());

        let sanitized_friendly = sanitize_device_name(&friendly_name);
        let friendly_name = if sanitized_friendly.is_empty() {
            sanitized_host
                .as_deref()
                .and_then(host_stem_fallback)
                .unwrap_or_else(|| "Wireless Display".to_string())
        } else {
            sanitized_friendly
        };

        let model = txt_map
            .get("model")
            .filter(|s| !is_unknown_model(s))
            .or_else(|| txt_map.get("am").filter(|s| !is_unknown_model(s)))
            .or_else(|| txt_map.get("manufacturer").filter(|s| !is_unknown_model(s)))
            .map(|s| sanitize_device_name(s))
            .filter(|s| !is_unknown_model(s))
            .or_else(|| {
                txt_map
                    .get("osvers")
                    .filter(|v| is_explicit_macos_osvers(v))
                    .map(|_| "macOS".to_string())
            })
            .unwrap_or_else(|| "Unknown".to_string());

        let feat_str = txt_map
            .get("features")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| txt_map.get("ft").filter(|s| !s.trim().is_empty()))
            .map(String::as_str)
            .unwrap_or("");
        let mut features = AirPlayFeatures::parse(feat_str).unwrap_or_default();
        if features.bits() == 0 {
            features = infer_raop_txt_audio_features(&txt_map);
        }

        let flags_str = txt_map
            .get("flags")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| txt_map.get("sf").filter(|s| !s.trim().is_empty()))
            .or_else(|| txt_map.get("statusflags").filter(|s| !s.trim().is_empty()))
            .map(String::as_str)
            .unwrap_or("");
        let status_flags = AirPlayStatusFlags::parse(flags_str).unwrap_or_default();

        let public_key_hex = txt_map
            .get("pk")
            .and_then(|pk_hex| decode_public_key_hex(pk_hex));

        let pairing_id = txt_map
            .get("pi")
            .or_else(|| txt_map.get("psi"))
            .map(|s| sanitize_device_name(s))
            .filter(|s| !s.is_empty());
        let source_version = txt_map
            .get("srcvers")
            .or_else(|| txt_map.get("vs"))
            .map(|s| sanitize_device_name(s))
            .filter(|s| !s.is_empty());

        let resolved_host =
            sanitized_host.unwrap_or_else(|| format!("{}.local", friendly_name.replace(' ', "-")));

        Self {
            id: device_id,
            name: friendly_name,
            host_name: resolved_host,
            ip,
            port: if port == 0 {
                DEFAULT_AIRPLAY_PORT
            } else {
                port
            },
            model,
            features,
            status_flags,
            public_key_hex,
            pairing_id,
            source_version,
            max_display_mode: None,
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::MdnsMulticast,
        }
    }

    /// Merges attributes from a secondary advertisement (e.g., `_raop._tcp` merged with `_airplay._tcp`
    /// or unicast `GET /info` capabilities merged into an mDNS-discovered receiver).
    ///
    /// Upgrades placeholder IDs to hardware MAC IDs and refreshes `ip`, `port`, `name`, and
    /// `host_name` from authoritative records without letting lower-quality or bare PTR-only
    /// stubs clobber authoritative values.
    pub fn merge_from(&mut self, other: &DiscoveredDevice) {
        let self_auth = is_authoritative_record(self);
        let other_auth = is_authoritative_record(other);

        if (!is_mac_device_id(&self.id) && is_mac_device_id(&other.id))
            || (self.id.trim().is_empty() && !other.id.trim().is_empty())
        {
            self.id = other.id.clone();
        }

        let self_ip_q = ip_quality(self.ip);
        let other_ip_q = ip_quality(other.ip);
        if other_ip_q > self_ip_q
            || (other_auth && other_ip_q > 0 && (other_ip_q >= self_ip_q || !self_auth))
        {
            self.ip = other.ip;
        }

        if other.port != 0 {
            let avoid_raop_downgrade = self_auth
                && other_auth
                && other.discovery_source == DiscoverySource::MdnsMulticast
                && self.port == DEFAULT_AIRPLAY_PORT
                && other.port == 5000
                && (self.can_screen_mirror()
                    || self.supports_coreutils_pairing()
                    || self.supports_audio_streaming());
            if !avoid_raop_downgrade && (self.port == 0 || other_auth || !self_auth) {
                self.port = other.port;
            }
        }

        let other_name_clean = sanitize_device_name(&other.name);
        if !is_placeholder_name(&other_name_clean)
            && (is_placeholder_name(&self.name) || other_auth)
        {
            self.name = other_name_clean;
        }

        let other_host_clean = sanitize_device_name(other.host_name.trim().trim_end_matches('.'));
        if !is_placeholder_host_name(&other_host_clean) {
            let preserve_mdns_host_over_direct_ip = self_auth
                && self.discovery_source == DiscoverySource::MdnsMulticast
                && other.discovery_source == DiscoverySource::DirectIpGetInfo
                && !is_placeholder_host_name(&self.host_name);
            if is_placeholder_host_name(&self.host_name)
                || (other_auth && !preserve_mdns_host_over_direct_ip)
            {
                self.host_name = other_host_clean;
            }
        }

        self.features = AirPlayFeatures(self.features.bits() | other.features.bits());
        self.status_flags =
            AirPlayStatusFlags(self.status_flags.bits() | other.status_flags.bits());
        let other_model_clean = sanitize_device_name(&other.model);
        if (is_unknown_model(&self.model) && !is_unknown_model(&other_model_clean))
            || (!is_macos_model(&self.model) && is_macos_model(&other_model_clean))
        {
            self.model = other_model_clean;
        }
        if self.public_key_hex.is_none() && other.public_key_hex.is_some() {
            self.public_key_hex = other.public_key_hex.clone();
        }
        if self.pairing_id.is_none() && other.pairing_id.is_some() {
            self.pairing_id = other.pairing_id.clone();
        }
        if self.source_version.is_none() && other.source_version.is_some() {
            self.source_version = other.source_version.clone();
        }
        if self.max_display_mode.is_none() && other.max_display_mode.is_some() {
            self.max_display_mode = other.max_display_mode;
        }
        if other.keep_alive_send_stats_as_body {
            self.keep_alive_send_stats_as_body = true;
        }
        self.realtime_audio_formats |= other.realtime_audio_formats;
    }

    /// Returns `true` when `GET /info` advertised `48,000 Hz` 16-bit stereo Apple Lossless
    /// (`0x100000`, `ct = 2`) on a realtime/screen stream (`streamType = 96/100/102` or
    /// `supportedFormats.{screenStream, audioStream, lowLatencyAudioStream}`).
    #[inline]
    pub const fn supports_48khz_alac(&self) -> bool {
        (self.realtime_audio_formats & AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO) != 0
    }

    /// Returns `true` when `GET /info` advertised `48,000 Hz` 16-bit stereo LPCM (`0x8000`, `ct = 1`).
    #[inline]
    pub const fn supports_48khz_pcm(&self) -> bool {
        (self.realtime_audio_formats & AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO) != 0
    }

    /// Selects the highest-fidelity lossless `streamType = 96` wire format supported by this receiver:
    /// `ALAC_48KHz_16Bit_Stereo` (`0x100000`, `ct = 2`) -> `PCM_48KHz_16Bit_Stereo` (`0x8000`, `ct = 1`)
    /// -> `ALAC_44KHz_16Bit_Stereo` (`0x40000`, `ct = 2`).
    #[inline]
    pub const fn preferred_realtime_audio_format(&self) -> RealtimeAudioFormat {
        if self.supports_48khz_alac() {
            RealtimeAudioFormat::Alac48kHz16BitStereo
        } else if self.supports_48khz_pcm() {
            RealtimeAudioFormat::Pcm48kHz16BitStereo
        } else {
            RealtimeAudioFormat::Alac44kHz16BitStereo
        }
    }

    /// Returns the preferred realtime audio sample rate (`48,000 Hz` when advertised in `GET /info`,
    /// otherwise `44,100 Hz`).
    #[inline]
    pub const fn preferred_realtime_sample_rate(&self) -> u32 {
        self.preferred_realtime_audio_format().sample_rate()
    }

    #[inline]
    pub const fn can_screen_mirror(&self) -> bool {
        self.features.supports_screen_mirroring()
    }

    /// Returns `true` if this receiver advertises realtime or buffered AirPlay audio streaming
    /// capabilities (`AUDIO`, `AUDIO_ALAC`, `AUDIO_AAC_ELD`, `SUPPORTS_BUFFERED_AUDIO`, or
    /// `GET /info` `realtime_audio_formats`).
    #[inline]
    pub const fn supports_audio_streaming(&self) -> bool {
        self.features.supports_any_audio() || self.realtime_audio_formats != 0
    }

    /// Returns `true` if this receiver is a macOS laptop, desktop, or virtual machine running
    /// macOS AirPlay Receiver (which advertises `SCREEN_MIRRORING` bit 7 on Monterey+, but rejects
    /// third-party non-iCloud/Sidecar display mirroring and extending).
    pub fn is_macos_receiver(&self) -> bool {
        if is_macos_model(&self.model) {
            return true;
        }
        if is_unknown_model(&self.model) {
            return has_unambiguous_macos_label(&self.name)
                || has_unambiguous_macos_label(&self.host_name);
        }
        false
    }

    /// Classifies this receiver into [`ReceiverKind::DisplayAndAudio`], [`ReceiverKind::AudioOnly`],
    /// or [`ReceiverKind::Unsupported`].
    pub fn receiver_kind(&self) -> ReceiverKind {
        if self.is_macos_receiver() {
            return ReceiverKind::Unsupported;
        }
        if self.can_screen_mirror() {
            ReceiverKind::DisplayAndAudio
        } else if self.supports_audio_streaming() {
            ReceiverKind::AudioOnly
        } else {
            ReceiverKind::Unsupported
        }
    }

    /// Returns `true` if this receiver supports AirPlay screen mirroring and is a supported
    /// display target (excluding macOS computers).
    #[inline]
    pub fn is_supported_screen_receiver(&self) -> bool {
        self.receiver_kind() == ReceiverKind::DisplayAndAudio
    }

    /// Returns `true` if this receiver is a supported video mirroring display target (alias for
    /// [`Self::is_supported_screen_receiver`]).
    #[inline]
    pub fn supports_video_mirroring(&self) -> bool {
        self.is_supported_screen_receiver()
    }

    /// Returns `true` if this receiver is an audio-only AirPlay 2 speaker/AVR (e.g., HomePod)
    /// advertising audio without `SCREEN_MIRRORING` (and not a macOS computer).
    #[inline]
    pub fn is_audio_only(&self) -> bool {
        self.receiver_kind() == ReceiverKind::AudioOnly
    }

    /// Returns `true` if this receiver supports ThrowBeam audio casting (both `DisplayAndAudio`
    /// TVs and `AudioOnly` speakers, excluding macOS computers).
    #[inline]
    pub fn is_supported_audio_receiver(&self) -> bool {
        self.receiver_kind().supports_audio()
    }

    /// Returns `true` if this receiver is supported by ThrowBeam for either display+audio
    /// mirroring or audio-only casting (excluding macOS computers and incomplete stubs).
    #[inline]
    pub fn is_supported_receiver(&self) -> bool {
        self.receiver_kind().is_supported()
    }

    #[inline]
    pub const fn supports_coreutils_pairing(&self) -> bool {
        self.features.supports_coreutils_pairing()
    }

    #[inline]
    pub const fn requires_pairing(&self) -> bool {
        self.status_flags.requires_pairing()
    }
}

/// Retains all supported ThrowBeam receivers ([`ReceiverKind::DisplayAndAudio`] and
/// [`ReceiverKind::AudioOnly`]), dropping macOS computers and incomplete non-AirPlay stubs.
pub fn retain_supported_receivers(devices: &mut Vec<DiscoveredDevice>) {
    devices.retain(DiscoveredDevice::is_supported_receiver);
}

#[inline]
fn is_unknown_model(model: &str) -> bool {
    let trimmed = model.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown")
}

#[inline]
fn is_explicit_macos_osvers(osvers: &str) -> bool {
    let lower = osvers.trim().to_ascii_lowercase();
    lower.starts_with("macos") || lower.starts_with("mac os")
}

/// Returns `true` if an AirPlay `model` / `am` identifier belongs to an Apple Mac computer
/// or macOS virtual machine (case-insensitive).
///
/// Matches:
/// - Classic & product-line prefixes (`MacBookAir*`, `MacBookPro*`, `MacBook*`, `iMac*`,
///   `Macmini*`, `MacStudio*`, `MacPro*`, `Xserve*`, `VirtualMac*`).
/// - Modern Apple Silicon unified identifiers (`Mac13,1`, `Mac14,2`, `Mac14,15`, `Mac15,12`,
///   `Mac16,12`, `Mac<digit>*`, plus exact `"mac"` / `"macos"`).
pub fn is_macos_model(model: &str) -> bool {
    let m = model.trim().to_ascii_lowercase();
    if m.is_empty() || m == "unknown" {
        return false;
    }

    const MAC_PRODUCT_PREFIXES: &[&str] = &[
        "macbookair",
        "macbookpro",
        "macbook",
        "imac",
        "macmini",
        "mac mini",
        "macstudio",
        "mac studio",
        "macpro",
        "mac pro",
        "xserve",
        "virtualmac",
        "virtual mac",
    ];
    if MAC_PRODUCT_PREFIXES
        .iter()
        .any(|prefix| m.starts_with(prefix))
    {
        return true;
    }

    if m == "mac" || m == "macos" || m.starts_with("macos ") || m.starts_with("macos/") {
        return true;
    }

    m.strip_prefix("mac").is_some_and(|rest| {
        rest.trim_start()
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_digit)
    })
}

fn has_unambiguous_macos_label(raw: &str) -> bool {
    let mut s = raw.trim().trim_end_matches('.');
    for suffix in ["._airplay._tcp.local", "._raop._tcp.local", ".local"] {
        if s.len() >= suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
            s = s[..s.len() - suffix.len()].trim_end_matches('.');
        }
    }
    let tokens: Vec<String> = s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();

    for tok in &tokens {
        if tok.starts_with("macbook")
            || tok == "imac"
            || tok == "imacpro"
            || tok.starts_with("macmini")
            || tok.starts_with("macstudio")
            || tok.starts_with("macpro")
            || tok.starts_with("xserve")
            || tok.starts_with("virtualmac")
            || tok == "macos"
        {
            return true;
        }
    }

    for pair in tokens.windows(2) {
        let (a, b) = (pair[0].as_str(), pair[1].as_str());
        if a == "mac" && matches!(b, "mini" | "studio" | "pro" | "os") {
            return true;
        }
        if matches!(a, "mba" | "mbp") && !b.is_empty() && b.bytes().all(|ch| ch.is_ascii_digit()) {
            return true;
        }
    }

    false
}

fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

fn parse_feature_half_word(raw: &str, label: &str) -> Result<u64, CoreError> {
    let clean = strip_hex_prefix(raw.trim()).trim();
    if clean.is_empty() {
        return Err(CoreError::ProtocolParse(format!(
            "empty {label} feature word '{raw}'"
        )));
    }
    let val = u64::from_str_radix(clean, 16).map_err(|e| {
        CoreError::ProtocolParse(format!("failed to parse {label} feature word '{raw}': {e}"))
    })?;
    if val > u64::from(u32::MAX) {
        return Err(CoreError::ProtocolParse(format!(
            "{label} feature word '{raw}' exceeds 32 bits"
        )));
    }
    Ok(val)
}

fn normalize_device_id_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Canonicalize bare 12-hex ("02AABBCCDD01") or hyphen-separated ("02-AA-BB-CC-DD-01") MACs.
    let hex_only: String = trimmed.chars().filter(|c| *c != ':' && *c != '-').collect();
    let is_sep_mac = trimmed.len() == 17
        && trimmed.as_bytes().iter().enumerate().all(|(i, b)| {
            if i % 3 == 2 {
                *b == b':' || *b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    if (trimmed.len() == 12 || is_sep_mac)
        && hex_only.len() == 12
        && hex_only.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let upper = hex_only.to_ascii_uppercase();
        let mut out = String::with_capacity(17);
        for i in (0..12).step_by(2) {
            if i > 0 {
                out.push(':');
            }
            out.push_str(&upper[i..i + 2]);
        }
        return out;
    }
    trimmed.to_ascii_uppercase()
}

fn decode_public_key_hex(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':' && *c != '-')
        .collect();
    decode_hex_vec(&cleaned)
        .ok()
        .filter(|b| b.len() == 32)
        .map(|b| encode_hex(&b))
}

fn infer_raop_txt_audio_features(txt_map: &BTreeMap<String, String>) -> AirPlayFeatures {
    let mut bits = 0u64;
    if let Some(cn) = txt_map.get("cn") {
        for tok in cn.split(',').map(str::trim) {
            match tok {
                "0" => bits |= AirPlayFeatures::AUDIO,
                "1" => bits |= AirPlayFeatures::AUDIO | AirPlayFeatures::AUDIO_ALAC,
                "2" => bits |= AirPlayFeatures::AUDIO,
                "3" => bits |= AirPlayFeatures::AUDIO | AirPlayFeatures::AUDIO_AAC_ELD,
                _ => {}
            }
        }
    }
    if bits == 0
        && txt_map.contains_key("ch")
        && txt_map.contains_key("sr")
        && txt_map.contains_key("ss")
    {
        bits |= AirPlayFeatures::AUDIO;
    }
    AirPlayFeatures(bits)
}

fn describe_get_info_status(status_code: u16) -> String {
    match status_code {
        401 | 403 | 470 => format!(
            "GET /info returned HTTP/RTSP {status_code} (access denied — check the TV/speaker's AirPlay access policy is set to 'Everyone' or 'Same Network')"
        ),
        404 => "GET /info returned 404 Not Found (endpoint is reachable, but does not expose an AirPlay 2 /info service on this port)".to_string(),
        500..=599 => format!(
            "GET /info returned server error {status_code} (receiver AirPlay daemon may still be initializing; retry in a few seconds)"
        ),
        other => format!("GET /info returned non-200 status code: {other}"),
    }
}

/// Builds the wire-format RTSP `GET /info` request for Direct-IP Travel Mode (`sans-I/O`).
pub fn build_get_info_request(host_header: &str) -> Vec<u8> {
    format!(
        "GET /info RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: AirPlay/320.20\r\nHost: {host_header}\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// Parses a decoded [`HttpMessage`] from `GET /info` into a [`DiscoveredDevice`] (`sans-I/O`).
pub fn parse_get_info_http_message(
    msg: &HttpMessage,
    ip: IpAddr,
    port: u16,
) -> Result<DiscoveredDevice, CoreError> {
    let status_code = msg.status_code.ok_or_else(|| {
        CoreError::ProtocolParse("GET /info HTTP message missing status code".to_string())
    })?;
    if status_code != 200 {
        return Err(CoreError::ProtocolParse(describe_get_info_status(
            status_code,
        )));
    }
    parse_get_info_response(&msg.body, ip, port)
}

/// Direct-IP Travel Mode: Probes an AirPlay 2 receiver via unicast TCP `GET /info`
/// when hotel, conference room, or enterprise Wi-Fi blocks multicast mDNS.
///
/// Enforces LAN/local scope policy by default (`allow_non_lan = false`), unconditionally
/// rejecting cloud metadata endpoints (`169.254.169.254`). Use [`probe_direct_ip_with_policy`]
/// to explicitly opt in to non-LAN/public targets.
pub fn probe_direct_ip(addr_str: &str, timeout: Duration) -> Result<DiscoveredDevice, CoreError> {
    probe_direct_ip_with_policy(addr_str, timeout, false)
}

/// Direct-IP Travel Mode probe with explicit non-LAN scope policy:
/// - Always rejects cloud metadata (`169.254.169.254`, `::ffff:169.254.169.254`, `fd00:ec2::254`),
///   unspecified, and multicast endpoints, even when `allow_non_lan == true`.
/// - Rejects [`DirectIpScope::PublicNonLan`] targets unless `allow_non_lan == true`.
pub fn probe_direct_ip_with_policy(
    addr_str: &str,
    timeout: Duration,
    allow_non_lan: bool,
) -> Result<DiscoveredDevice, CoreError> {
    let normalized_addr = normalize_direct_ip_addr(addr_str);

    let sock_addr: SocketAddr = normalized_addr
        .to_socket_addrs()
        .map_err(|e| {
            CoreError::InvalidArgument(format!("invalid direct-IP address '{addr_str}': {e}"))
        })?
        .next()
        .ok_or_else(|| CoreError::InvalidArgument(format!("could not resolve '{addr_str}'")))?;

    validate_direct_ip_target(sock_addr.ip(), allow_non_lan)?;

    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)?;
    let initial_rem = deadline.saturating_duration_since(Instant::now());
    if initial_rem.is_zero() {
        return Err(CoreError::Network(
            "timed out before sending GET /info request".to_string(),
        ));
    }
    stream.set_read_timeout(Some(initial_rem))?;
    stream.set_write_timeout(Some(initial_rem))?;

    let req = build_get_info_request(&sock_addr.to_string());
    stream.write_all(&req)?;

    let (status_code, _headers, body) = read_rtsp_or_http_response(&mut stream, deadline)?;
    if status_code != 200 {
        return Err(CoreError::ProtocolParse(describe_get_info_status(
            status_code,
        )));
    }

    parse_get_info_response(&body, sock_addr.ip(), sock_addr.port())
}

/// Parses the binary plist (`bplist00`) body returned by `GET /info` into a [`DiscoveredDevice`].
pub fn parse_get_info_response(
    body: &[u8],
    ip: IpAddr,
    port: u16,
) -> Result<DiscoveredDevice, CoreError> {
    let plist = parse_bplist(body)?;
    let dict = plist.as_dict().ok_or_else(|| {
        CoreError::BinaryPlist("GET /info root bplist object is not a dictionary".to_string())
    })?;

    let id = dict
        .get("deviceID")
        .or_else(|| dict.get("deviceid"))
        .or_else(|| dict.get("macAddress"))
        .or_else(|| dict.get("macaddress"))
        .and_then(BplistValue::as_str)
        .map(normalize_device_id_str)
        .map(|s| {
            if is_mac_device_id(&s) {
                s
            } else {
                sanitize_device_name(&s)
            }
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "00:00:00:00:00:00".to_string());

    let name = dict
        .get("name")
        .or_else(|| dict.get("deviceName"))
        .or_else(|| dict.get("friendlyName"))
        .and_then(BplistValue::as_str)
        .map(sanitize_device_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Wireless Display".to_string());

    let model = dict
        .get("model")
        .and_then(BplistValue::as_str)
        .map(sanitize_device_name)
        .filter(|s| !is_unknown_model(s))
        .or_else(|| {
            dict.get("modelName")
                .and_then(BplistValue::as_str)
                .map(sanitize_device_name)
                .filter(|s| !is_unknown_model(s))
        })
        .or_else(|| {
            dict.get("am")
                .and_then(BplistValue::as_str)
                .map(sanitize_device_name)
                .filter(|s| !is_unknown_model(s))
        })
        .or_else(|| {
            dict.get("manufacturer")
                .and_then(BplistValue::as_str)
                .map(sanitize_device_name)
                .filter(|s| !is_unknown_model(s))
        })
        .unwrap_or_else(|| "Unknown".to_string());

    let features = match dict.get("features").or_else(|| dict.get("ft")) {
        Some(BplistValue::UInt(v)) => AirPlayFeatures(*v),
        Some(BplistValue::Int(v)) => AirPlayFeatures(*v as u64),
        Some(BplistValue::String(s)) => AirPlayFeatures::parse(s)?,
        _ => AirPlayFeatures(0),
    };

    let status_flags = match dict
        .get("statusFlags")
        .or_else(|| dict.get("flags"))
        .or_else(|| dict.get("sf"))
    {
        Some(BplistValue::UInt(v)) => AirPlayStatusFlags(*v as u32),
        Some(BplistValue::Int(v)) => AirPlayStatusFlags(*v as u32),
        Some(BplistValue::String(s)) => AirPlayStatusFlags::parse(s)?,
        _ => AirPlayStatusFlags(0),
    };

    let public_key_hex = match dict.get("pk").or_else(|| dict.get("publicKey")) {
        Some(BplistValue::Data(bytes)) if bytes.len() == 32 => Some(encode_hex(bytes)),
        Some(BplistValue::String(s)) => decode_public_key_hex(s),
        _ => None,
    };

    let pairing_id = dict
        .get("pi")
        .or_else(|| dict.get("psi"))
        .and_then(BplistValue::as_str)
        .map(sanitize_device_name)
        .filter(|s| !s.is_empty());

    let source_version = dict
        .get("sourceVersion")
        .or_else(|| dict.get("srcvers"))
        .or_else(|| dict.get("vs"))
        .and_then(BplistValue::as_str)
        .map(sanitize_device_name)
        .filter(|s| !s.is_empty());

    let max_display_mode = dict.get("displays").and_then(|v| match v {
        BplistValue::Array(arr) => arr
            .iter()
            .filter_map(|entry| {
                let d = entry.as_dict()?;
                let w = d
                    .get("width")
                    .or_else(|| d.get("widthPixels"))
                    .and_then(bplist_positive_u32)?;
                let h = d
                    .get("height")
                    .or_else(|| d.get("heightPixels"))
                    .and_then(bplist_positive_u32)?;
                let hz = d
                    .get("refreshRate")
                    .or_else(|| d.get("maxFPS"))
                    .and_then(bplist_positive_u32)
                    .unwrap_or(60);
                Some((w, h, hz))
            })
            .max_by_key(|&(w, h, hz)| (u64::from(w) * u64::from(h), hz)),
        _ => None,
    });

    let keep_alive_send_stats_as_body = match dict.get("keepAliveSendStatsAsBody") {
        Some(BplistValue::Bool(v)) => *v,
        Some(BplistValue::UInt(v)) => *v != 0,
        Some(BplistValue::Int(v)) => *v != 0,
        Some(BplistValue::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
        }
        _ => false,
    };

    let realtime_audio_formats = extract_realtime_audio_formats(dict);

    Ok(DiscoveredDevice {
        id,
        host_name: format!("{}.local", name.replace(' ', "-")),
        name,
        ip,
        port,
        model,
        features,
        status_flags,
        public_key_hex,
        pairing_id,
        source_version,
        max_display_mode,
        keep_alive_send_stats_as_body,
        realtime_audio_formats,
        discovery_source: DiscoverySource::DirectIpGetInfo,
    })
}

#[inline]
fn bplist_bits_u64(val: &BplistValue) -> Option<u64> {
    match val {
        BplistValue::UInt(v) => Some(*v),
        BplistValue::Int(v) => Some(*v as u64),
        _ => None,
    }
}

#[inline]
fn bplist_positive_u32(val: &BplistValue) -> Option<u32> {
    match val {
        BplistValue::UInt(v) if *v > 0 && *v <= u64::from(u32::MAX) => Some(*v as u32),
        BplistValue::Int(v) if *v > 0 && *v <= i64::from(u32::MAX) => Some(*v as u32),
        BplistValue::Real(r) if r.is_finite() && *r > 0.0 && *r <= f64::from(u32::MAX) => {
            let rounded = r.round() as u32;
            (rounded > 0).then_some(rounded)
        }
        _ => None,
    }
}

/// Extracts the receiver's realtime (`streamType = 96`) `AirPlayAudioFormat` bitmask from `GET /info`:
/// 1. Classic `audioFormats` array (`type == 96 | 100 | 102`, or untyped entries): combines
///    `audioOutputFormats` and `audioInputFormats` while strictly ignoring `type == 103` buffered music.
/// 2. Modern `tvOS 27` `supportedFormats` dictionary: combines `screenStream`, `audioStream`, and
///    `lowLatencyAudioStream` while NEVER mixing `bufferStream` (`streamType = 103` buffered 2-second
///    music mode, e.g. `0x200000` 24-bit ALAC on `AppleTV11,1` `tvOS 27.2.1` where realtime
///    `screenStream`/`audioStream` is strictly `0x0144_0800` `44.1 kHz`).
/// 3. `supportedAudioFormatsExtended` realtime/screen bit-index arrays (`screenStream`, `audioStream`,
///    `lowLatencyAudioStream`; bit indices `0..64` map to `1u64 << bit_idx`), again ignoring `bufferStream`.
fn extract_realtime_audio_formats(dict: &BTreeMap<String, BplistValue>) -> u64 {
    let mut mask = 0u64;

    if let Some(BplistValue::Array(entries)) = dict.get("audioFormats") {
        for entry in entries {
            let Some(af) = entry.as_dict() else {
                continue;
            };
            let stream_type = af.get("type").and_then(bplist_bits_u64);
            if matches!(stream_type, None | Some(96 | 100 | 102)) {
                if let Some(out_fmt) = af.get("audioOutputFormats").and_then(bplist_bits_u64) {
                    mask |= out_fmt;
                }
                if let Some(in_fmt) = af.get("audioInputFormats").and_then(bplist_bits_u64) {
                    mask |= in_fmt;
                }
            }
        }
    }

    if let Some(BplistValue::Dict(sf)) = dict.get("supportedFormats") {
        for key in ["screenStream", "audioStream", "lowLatencyAudioStream"] {
            if let Some(bits) = sf.get(key).and_then(bplist_bits_u64) {
                mask |= bits;
            }
        }
    }

    if let Some(BplistValue::Dict(ext)) = dict.get("supportedAudioFormatsExtended") {
        for key in ["screenStream", "audioStream", "lowLatencyAudioStream"] {
            match ext.get(key) {
                Some(BplistValue::Array(indices)) => {
                    for item in indices {
                        if let Some(bit_idx) = bplist_bits_u64(item) {
                            if bit_idx < 64 {
                                mask |= 1u64 << bit_idx;
                            }
                        }
                    }
                }
                Some(other) => {
                    if let Some(bits) = bplist_bits_u64(other) {
                        mask |= bits;
                    }
                }
                None => {}
            }
        }
    }

    mask
}

type RawRtspHttpResponse = (u16, BTreeMap<String, String>, Vec<u8>);

fn read_chunk_before_deadline(
    stream: &mut TcpStream,
    chunk: &mut [u8],
    deadline: Instant,
) -> std::io::Result<usize> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "RTSP/HTTP response exceeded total deadline",
            ));
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(chunk) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn read_rtsp_or_http_response(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<RawRtspHttpResponse, CoreError> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end_pos;

    loop {
        let n = read_chunk_before_deadline(stream, &mut chunk, deadline)?;
        if n == 0 {
            return Err(CoreError::Network(
                "EOF while reading RTSP/HTTP response headers".to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_crlf_crlf(&buf) {
            if pos > crate::airplay2::http::MAX_HTTP_HEADER_BYTES {
                return Err(CoreError::ProtocolParse(format!(
                    "RTSP/HTTP response header ({pos} bytes) exceeded {} byte limit",
                    crate::airplay2::http::MAX_HTTP_HEADER_BYTES
                )));
            }
            header_end_pos = pos + 4;
            break;
        }
        if buf.len() > crate::airplay2::http::MAX_HTTP_HEADER_BYTES {
            return Err(CoreError::ProtocolParse(
                "RTSP/HTTP response header exceeded 64 KB limit".to_string(),
            ));
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..header_end_pos - 4]);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if status_line.is_empty()
        || status_line.contains('\r')
        || status_line.contains('\n')
        || status_line.starts_with(' ')
        || status_line.contains('\t')
    {
        return Err(CoreError::ProtocolParse(
            "malformed RTSP/HTTP status line".to_string(),
        ));
    }
    let mut parts = status_line.split(' ');
    let proto = parts.next().unwrap_or("");
    let has_valid_proto = proto
        .strip_prefix("HTTP/")
        .or_else(|| proto.strip_prefix("RTSP/"))
        .is_some_and(|version| !version.is_empty());
    if !has_valid_proto {
        return Err(CoreError::ProtocolParse(format!(
            "unexpected response protocol '{proto}' in status line '{status_line}'"
        )));
    }
    let code_str = parts.next().ok_or_else(|| {
        CoreError::ProtocolParse(format!("malformed status line '{status_line}'"))
    })?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::ProtocolParse(format!(
            "invalid 3-digit status code '{code_str}'"
        )));
    }
    let status_code = code_str
        .parse::<u16>()
        .map_err(|e| CoreError::ProtocolParse(format!("invalid status code: {e}")))?;

    let (headers, content_length) =
        crate::airplay2::http::parse_http_headers_and_content_length(lines)?;

    // Grow incrementally instead of eagerly pre-allocating up to MAX_HTTP_BODY_BYTES (4 MiB)
    // before body bytes arrive over TCP.
    let mut body = Vec::with_capacity(content_length.min(DIRECT_IP_BODY_INITIAL_CAP_BYTES));
    if status_code == 200 && !headers.contains_key("content-length") {
        // Close-delimited fallback for quirky third-party TVs that omit Content-Length on 200 OK
        // GET /info. Non-200 RTSP responses without Content-Length carry no body per RFC 2326 and
        // must return immediately on persistent connections without waiting for close/timeout.
        if buf.len() > header_end_pos {
            let already = &buf[header_end_pos..];
            if already.len() > crate::airplay2::http::MAX_HTTP_BODY_BYTES {
                return Err(CoreError::ProtocolParse(
                    "close-delimited GET /info body exceeded maximum body limit".to_string(),
                ));
            }
            body.extend_from_slice(already);
        }
        loop {
            match read_chunk_before_deadline(stream, &mut chunk, deadline) {
                Ok(0) => break,
                Ok(n) => {
                    if body.len().saturating_add(n) > crate::airplay2::http::MAX_HTTP_BODY_BYTES {
                        return Err(CoreError::ProtocolParse(
                            "close-delimited GET /info body exceeded maximum body limit"
                                .to_string(),
                        ));
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                Err(e)
                    if (e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut)
                        && !body.is_empty() =>
                {
                    break;
                }
                Err(e) => return Err(CoreError::from(e)),
            }
        }
    } else {
        if buf.len() > header_end_pos {
            let already = &buf[header_end_pos..];
            let take = already.len().min(content_length);
            body.extend_from_slice(&already[..take]);
        }

        while body.len() < content_length {
            let n = read_chunk_before_deadline(stream, &mut chunk, deadline)?;
            if n == 0 {
                return Err(CoreError::Network(format!(
                    "unexpected EOF reading response body ({}/{})",
                    body.len(),
                    content_length
                )));
            }
            let rem = content_length - body.len();
            body.extend_from_slice(&chunk[..n.min(rem)]);
        }
    }

    Ok((status_code, headers, body))
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[inline]
fn is_mac_device_id(id: &str) -> bool {
    let trimmed = id.trim();
    let bytes = trimmed.as_bytes();
    bytes.len() == 17
        && bytes.iter().enumerate().all(|(idx, b)| {
            if idx % 3 == 2 {
                *b == b':'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        && trimmed != "00:00:00:00:00:00"
}

#[inline]
fn is_authoritative_record(dev: &DiscoveredDevice) -> bool {
    dev.discovery_source == DiscoverySource::DirectIpGetInfo
        || is_mac_device_id(&dev.id)
        || dev.features.bits() != 0
        || !is_unknown_model(&dev.model)
        || dev.public_key_hex.is_some()
        || dev.source_version.is_some()
}

#[inline]
fn is_placeholder_name(name: &str) -> bool {
    let t = name.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("wireless display")
        || t.eq_ignore_ascii_case("unknown")
        || is_mac_device_id(t)
}

#[inline]
fn is_placeholder_host_name(host: &str) -> bool {
    let t = host.trim().trim_end_matches('.');
    t.is_empty()
        || t.eq_ignore_ascii_case("wireless-display.local")
        || t.eq_ignore_ascii_case("unknown.local")
        || t.eq_ignore_ascii_case("localhost")
        || t.eq_ignore_ascii_case("localhost.local")
}

#[inline]
fn is_ipv6_unicast_link_local(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

#[inline]
fn ip_quality(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                0
            } else if v4.is_loopback() {
                1
            } else if v4.is_link_local() {
                4
            } else {
                5
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                0
            } else if v6.is_loopback() {
                1
            } else if is_ipv6_unicast_link_local(v6) {
                2
            } else {
                3
            }
        }
    }
}

#[inline]
fn normalize_dns_key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

#[inline]
pub(crate) fn is_mdns_multicast_target(target_addr: SocketAddr) -> bool {
    matches!(
        target_addr,
        SocketAddr::V4(v4) if *v4.ip() == MDNS_MULTICAST_V4 && v4.port() == MDNS_PORT
    )
}

/// Enumerates active non-loopback `IFF_UP | IFF_MULTICAST` IPv4 interface addresses via
/// `libc::getifaddrs`, falling back to `[Ipv4Addr::UNSPECIFIED]` when none are available or on
/// non-Unix targets.
pub(crate) fn enumerate_multicast_ipv4_interfaces() -> Vec<Ipv4Addr> {
    #[cfg(unix)]
    {
        let mut addrs: Vec<Ipv4Addr> = Vec::new();
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `&mut ifap` is a valid aligned pointer to a local `*mut libc::ifaddrs`; on
        // success (`rc == 0`), `libc::getifaddrs` allocates a linked list freed below.
        let rc = unsafe { libc::getifaddrs(&mut ifap) };
        if rc == 0 && !ifap.is_null() {
            let mut cur = ifap;
            while !cur.is_null() {
                // SAFETY: `cur` is a non-null node in the live linked list returned by
                // `libc::getifaddrs` and remains valid until `libc::freeifaddrs(ifap)` below.
                let ifa = unsafe { &*cur };
                let flags = ifa.ifa_flags as libc::c_int;
                let is_up = (flags & libc::IFF_UP) != 0;
                let is_loopback = (flags & libc::IFF_LOOPBACK) != 0;
                let is_multicast = (flags & libc::IFF_MULTICAST) != 0;
                if is_up && !is_loopback && is_multicast && !ifa.ifa_addr.is_null() {
                    // SAFETY: `ifa.ifa_addr` was verified non-null above and points to a valid
                    // kernel-populated `libc::sockaddr` within the `getifaddrs` allocation.
                    let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
                    if family == libc::AF_INET {
                        // SAFETY: `sa_family == AF_INET` guarantees `ifa.ifa_addr` points to a
                        // readable `libc::sockaddr_in`; `read_unaligned` avoids alignment UB.
                        let sin = unsafe {
                            std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>())
                        };
                        let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                        if !ip.is_unspecified() && !ip.is_loopback() && !addrs.contains(&ip) {
                            addrs.push(ip);
                        }
                    }
                }
                cur = ifa.ifa_next;
            }
            // SAFETY: `ifap` was returned by a successful `libc::getifaddrs` call and all
            // references into the list have ended.
            unsafe { libc::freeifaddrs(ifap) };
        }
        if addrs.is_empty() {
            addrs.push(Ipv4Addr::UNSPECIFIED);
        }
        addrs
    }
    #[cfg(not(unix))]
    {
        vec![Ipv4Addr::UNSPECIFIED]
    }
}

#[cfg(unix)]
pub(crate) fn set_socket_multicast_if_v4_fd(
    fd: libc::c_int,
    iface_ip: Ipv4Addr,
) -> std::io::Result<()> {
    let addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(iface_ip.octets()),
    };
    // SAFETY: `fd` is a valid open IPv4 UDP socket descriptor from the caller, and `&addr` points
    // to a stack-allocated `libc::in_addr` with its exact byte length passed as `optlen`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            (&addr as *const libc::in_addr).cast::<libc::c_void>(),
            std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn bind_shared_mdns_udp_socket() -> std::io::Result<UdpSocket> {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    let sock_type = {
        #[cfg(target_os = "linux")]
        {
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC
        }
        #[cfg(not(target_os = "linux"))]
        {
            libc::SOCK_DGRAM
        }
    };

    // SAFETY: `libc::socket` creates a new kernel socket descriptor with no memory-safety
    // preconditions; errors (`raw_fd < 0`) are checked immediately below.
    let raw_fd = unsafe { libc::socket(libc::AF_INET, sock_type, 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw_fd >= 0` was just created by `libc::socket` and has no other owner, so
    // transferring exclusive ownership into `OwnedFd` is sound.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned_fd.as_raw_fd();

    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: `fd` is an open socket descriptor owned by `owned_fd`; `F_SETFD` accepts a
        // single integer flag (`FD_CLOEXEC`).
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }

    // Use ONLY SO_REUSEADDR = 1 (never SO_REUSEPORT, which fails cross-UID against avahi-daemon).
    let reuse: libc::c_int = 1;
    // SAFETY: `fd` is owned by live `owned_fd`, and `&reuse` points to a stack-allocated
    // `libc::c_int` with exact length `size_of::<libc::c_int>()`.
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
    // before setting `sin_family`, `sin_port`, and `sin_addr`.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = MDNS_PORT.to_be();
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(Ipv4Addr::UNSPECIFIED.octets()),
    };

    // SAFETY: `fd` is owned by live `owned_fd`, and `&addr` points to a fully initialized
    // `libc::sockaddr_in` with its exact byte length passed to `libc::bind`.
    let rc_bind = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc_bind == 0 {
        return Ok(UdpSocket::from(owned_fd));
    }

    // Fall back to ephemeral 0.0.0.0:0 ONLY when binding 0.0.0.0:5353 fails.
    drop(owned_fd);
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
}

#[cfg(not(unix))]
fn bind_shared_mdns_udp_socket() -> std::io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, MDNS_PORT))
        .or_else(|_| UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)))
}

/// Opens a UDP socket configured for mDNS discovery:
/// - When `target_addr` is `224.0.0.251:5353`: binds `0.0.0.0:5353` with `SO_REUSEADDR = 1`
///   (falling back to `0.0.0.0:0` only on bind error), sets `IP_MULTICAST_TTL = 255` and
///   `IP_MULTICAST_LOOP = 1`, enumerates active IPv4 multicast interfaces, and joins
///   `224.0.0.251` on each interface.
/// - For non-multicast targets (such as loopback unit-test responders): binds an ephemeral port.
pub(crate) fn open_mdns_udp_socket(
    target_addr: SocketAddr,
) -> Result<(UdpSocket, Option<Vec<Ipv4Addr>>), CoreError> {
    if is_mdns_multicast_target(target_addr) {
        let socket = bind_shared_mdns_udp_socket()?;
        let _ = socket.set_multicast_ttl_v4(255);
        let _ = socket.set_multicast_loop_v4(true);

        let interfaces = enumerate_multicast_ipv4_interfaces();
        let mut joined_any = false;
        for &iface_ip in &interfaces {
            if socket
                .join_multicast_v4(&MDNS_MULTICAST_V4, &iface_ip)
                .is_ok()
            {
                joined_any = true;
            }
        }
        if !joined_any && !interfaces.contains(&Ipv4Addr::UNSPECIFIED) {
            let _ = socket.join_multicast_v4(&MDNS_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
        }

        Ok((socket, Some(interfaces)))
    } else {
        let bind_addr: SocketAddr = if target_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let socket = UdpSocket::bind(bind_addr)?;
        Ok((socket, None))
    }
}

fn send_mdns_query_sync(
    socket: &UdpSocket,
    target_addr: SocketAddr,
    query_pkt: &[u8],
    multicast_ifaces: Option<&[Ipv4Addr]>,
) -> Result<(), CoreError> {
    let Some(ifaces) = multicast_ifaces else {
        socket.send_to(query_pkt, target_addr)?;
        return Ok(());
    };

    let mut sent_any = false;
    let mut last_err: Option<std::io::Error> = None;
    for &iface_ip in ifaces {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if let Err(err) = set_socket_multicast_if_v4_fd(socket.as_raw_fd(), iface_ip) {
                last_err = Some(err);
                continue;
            }
        }
        #[cfg(not(unix))]
        let _ = iface_ip;

        match socket.send_to(query_pkt, target_addr) {
            Ok(_) => sent_any = true,
            Err(err) => last_err = Some(err),
        }
    }

    if sent_any {
        Ok(())
    } else {
        let detail = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no active IPv4 multicast interfaces".to_string());
        Err(CoreError::Network(format!(
            "failed to send mDNS query on any interface: {detail}"
        )))
    }
}

/// Performs RFC 6762 mDNS discovery for `_airplay._tcp.local.` and `_raop._tcp.local.`
/// over UDP multicast (`224.0.0.251:5353`), with an optional direct-IP fallback address.
pub fn discover_receivers(
    timeout: Duration,
    direct_ip_fallback: Option<&str>,
) -> Result<Vec<DiscoveredDevice>, CoreError> {
    let target_addr = SocketAddr::new(IpAddr::V4(MDNS_MULTICAST_V4), MDNS_PORT);
    let mut devices = match discover_mdns_on_target(target_addr, timeout) {
        Ok(found) => found,
        Err(_) if direct_ip_fallback.is_some() => Vec::new(),
        Err(err) => return Err(err),
    };

    if let Some(ip_str) = direct_ip_fallback {
        let probe_timeout = timeout.max(Duration::from_millis(1500));
        let direct_dev = probe_direct_ip(ip_str, probe_timeout)?;
        if let Some(existing) = devices.iter_mut().find(|d| {
            d.id.eq_ignore_ascii_case(&direct_dev.id)
                || (!(is_mac_device_id(&d.id) && is_mac_device_id(&direct_dev.id))
                    && d.ip == direct_dev.ip
                    && d.port == direct_dev.port)
        }) {
            existing.merge_from(&direct_dev);
        } else {
            devices.push(direct_dev);
        }
    }

    Ok(devices)
}

/// Sends DNS-SD `QM` (`QCLASS = 0x0001`, `QU = 0`) PTR queries for `_airplay._tcp.local.` and
/// `_raop._tcp.local.` to `target_addr` and accumulates DNS responses for `timeout`.
pub fn discover_mdns_on_target(
    target_addr: SocketAddr,
    timeout: Duration,
) -> Result<Vec<DiscoveredDevice>, CoreError> {
    let (socket, multicast_ifaces) = open_mdns_udp_socket(target_addr)?;
    let query_pkt = build_mdns_ptr_query(&["_airplay._tcp.local", "_raop._tcp.local"]);
    send_mdns_query_sync(
        &socket,
        target_addr,
        &query_pkt,
        multicast_ifaces.as_deref(),
    )?;

    let start = Instant::now();
    let deadline = start + timeout;
    let mut retransmit_at = if timeout >= MDNS_RETRANSMIT_MIN_TIMEOUT {
        Some(start + MDNS_RETRANSMIT_DELAY)
    } else {
        None
    };

    let mut cache = MdnsRecordCache::new();
    let mut recv_buf = vec![0u8; MDNS_RECV_BUF_BYTES];

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }

        if let Some(retry_at) = retransmit_at {
            if now >= retry_at {
                let _ = send_mdns_query_sync(
                    &socket,
                    target_addr,
                    &query_pkt,
                    multicast_ifaces.as_deref(),
                );
                retransmit_at = None;
            }
        }

        let next_wake = match retransmit_at {
            Some(retry_at) => deadline.min(retry_at),
            None => deadline,
        };
        let remaining = next_wake.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            continue;
        }

        let _ = socket.set_read_timeout(Some(remaining.min(Duration::from_millis(200))));
        match socket.recv_from(&mut recv_buf) {
            Ok((n, src_addr)) => {
                let _ = cache.ingest_packet(&recv_buf[..n], src_addr.ip());
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => {
                // Keep reading until deadline on transient recv_from errors.
                let pause = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(20));
                if !pause.is_zero() {
                    std::thread::sleep(pause);
                }
            }
        }
    }

    Ok(cache.materialize_devices())
}

/// Builds a wire-format RFC 6762 `QM` (`QCLASS = 0x0001`, `QU = 0`) DNS query packet requesting
/// `PTR` (`0x000C`) records for `services` so responders reply via multicast (`224.0.0.251:5353`).
pub fn build_mdns_ptr_query(services: &[&str]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(128);
    // DNS Header: ID=0, Flags=0, QDCOUNT=services.len(), ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&(services.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    for svc in services {
        encode_dns_name(&mut pkt, svc);
        pkt.extend_from_slice(&12u16.to_be_bytes()); // QTYPE = PTR (12)
        pkt.extend_from_slice(&0x0001u16.to_be_bytes()); // QCLASS = IN (1), QU = 0 (QM)
    }
    pkt
}

#[derive(Debug, Clone)]
struct CachedMdnsInstance {
    display_full_name: String,
    fallback_ip: IpAddr,
    has_authoritative_rr: bool,
}

#[derive(Debug, Clone, Copy)]
struct InstanceMergeMeta {
    is_airplay: bool,
    has_srv: bool,
    has_resolved_ip: bool,
    has_txt: bool,
    has_mac_id: bool,
}

impl InstanceMergeMeta {
    #[inline]
    fn sort_key(self) -> (bool, bool, bool, bool, bool) {
        (
            self.has_resolved_ip,
            self.has_srv,
            self.has_mac_id,
            self.is_airplay,
            self.has_txt,
        )
    }
}

enum ParsedMdnsRecord {
    Ptr(String),
    Srv {
        instance: String,
        port: u16,
        target_host: String,
    },
    Txt {
        instance: String,
        entries: Vec<String>,
    },
    A {
        host: String,
        ip: Ipv4Addr,
    },
    Aaaa {
        host: String,
        ip: Ipv6Addr,
    },
}

/// Browse-scoped RFC 6762 mDNS record cache accumulating `PTR`, `SRV`, `TXT`, `A`, and `AAAA`
/// records across multiple multicast response packets using lowercased DNS names (`RFC 1035/6762`).
///
/// # Examples
///
/// ```rust
/// # fn main() -> Result<(), throwbeam_core::CoreError> {
/// use std::net::{IpAddr, Ipv4Addr};
/// use throwbeam_core::MdnsRecordCache;
///
/// fn push_dns_name(buf: &mut Vec<u8>, name: &str) {
///     for label in name.trim_end_matches('.').split('.') {
///         buf.push(label.len() as u8);
///         buf.extend_from_slice(label.as_bytes());
///     }
///     buf.push(0);
/// }
///
/// let mut pkt = Vec::new();
/// pkt.extend_from_slice(&0u16.to_be_bytes());      // ID
/// pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // Response + Authoritative
/// pkt.extend_from_slice(&0u16.to_be_bytes());      // QDCOUNT = 0
/// pkt.extend_from_slice(&4u16.to_be_bytes());      // ANCOUNT = 4
/// pkt.extend_from_slice(&0u16.to_be_bytes());      // NSCOUNT
/// pkt.extend_from_slice(&0u16.to_be_bytes());      // ARCOUNT
///
/// // PTR: _airplay._tcp.local -> LivingRoom._airplay._tcp.local
/// push_dns_name(&mut pkt, "_airplay._tcp.local");
/// pkt.extend_from_slice(&12u16.to_be_bytes());
/// pkt.extend_from_slice(&1u16.to_be_bytes());
/// pkt.extend_from_slice(&120u32.to_be_bytes());
/// let mut ptr_rdata = Vec::new();
/// push_dns_name(&mut ptr_rdata, "LivingRoom._airplay._tcp.local");
/// pkt.extend_from_slice(&(ptr_rdata.len() as u16).to_be_bytes());
/// pkt.extend_from_slice(&ptr_rdata);
///
/// // SRV: LivingRoom._airplay._tcp.local -> port 7000, LivingRoom.local
/// push_dns_name(&mut pkt, "LivingRoom._airplay._tcp.local");
/// pkt.extend_from_slice(&33u16.to_be_bytes());
/// pkt.extend_from_slice(&1u16.to_be_bytes());
/// pkt.extend_from_slice(&120u32.to_be_bytes());
/// let mut srv_rdata = Vec::new();
/// srv_rdata.extend_from_slice(&0u16.to_be_bytes());
/// srv_rdata.extend_from_slice(&0u16.to_be_bytes());
/// srv_rdata.extend_from_slice(&7000u16.to_be_bytes());
/// push_dns_name(&mut srv_rdata, "LivingRoom.local");
/// pkt.extend_from_slice(&(srv_rdata.len() as u16).to_be_bytes());
/// pkt.extend_from_slice(&srv_rdata);
///
/// // TXT: LivingRoom._airplay._tcp.local
/// push_dns_name(&mut pkt, "LivingRoom._airplay._tcp.local");
/// pkt.extend_from_slice(&16u16.to_be_bytes());
/// pkt.extend_from_slice(&1u16.to_be_bytes());
/// pkt.extend_from_slice(&120u32.to_be_bytes());
/// let mut txt_rdata = Vec::new();
/// for entry in [
///     "deviceid=02:AA:BB:CC:DD:02",
///     "features=0x4A7FDFD5,0x3C177FDE",
///     "model=AppleTV11,1",
/// ] {
///     txt_rdata.push(entry.len() as u8);
///     txt_rdata.extend_from_slice(entry.as_bytes());
/// }
/// pkt.extend_from_slice(&(txt_rdata.len() as u16).to_be_bytes());
/// pkt.extend_from_slice(&txt_rdata);
///
/// // A: LivingRoom.local -> 192.0.2.55
/// push_dns_name(&mut pkt, "LivingRoom.local");
/// pkt.extend_from_slice(&1u16.to_be_bytes());
/// pkt.extend_from_slice(&1u16.to_be_bytes());
/// pkt.extend_from_slice(&120u32.to_be_bytes());
/// pkt.extend_from_slice(&4u16.to_be_bytes());
/// pkt.extend_from_slice(&[192, 0, 2, 55]);
///
/// let mut cache = MdnsRecordCache::new();
/// let ingested = cache.ingest_packet(&pkt, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)))?;
/// assert!(ingested);
///
/// let devices = cache.materialize_devices();
/// assert_eq!(devices.len(), 1);
/// assert_eq!(devices[0].id, "02:AA:BB:CC:DD:02");
/// assert_eq!(devices[0].ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)));
/// assert_eq!(devices[0].port, 7000);
/// assert!(devices[0].can_screen_mirror());
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Default, Clone)]
pub struct MdnsRecordCache {
    instances: BTreeMap<String, CachedMdnsInstance>,
    srv_records: BTreeMap<String, (u16, String)>,
    txt_records: BTreeMap<String, Vec<String>>,
    a_records: BTreeMap<String, Ipv4Addr>,
    aaaa_records: BTreeMap<String, Ipv6Addr>,
}

impl MdnsRecordCache {
    /// Creates an empty browse-scoped mDNS record cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingests a single mDNS UDP packet into the cache.
    ///
    /// Returns `Ok(false)` without mutating the cache for non-response packets (`QR == 0`,
    /// e.g. other hosts' queries carrying RFC 6762 §7.1 Known-Answer records) or non-zero
    /// `OPCODE`/`RCODE`. `TTL == 0` goodbye records (`RFC 6762 §10.1`) are ignored.
    pub fn ingest_packet(&mut self, pkt: &[u8], fallback_ip: IpAddr) -> Result<bool, CoreError> {
        if pkt.len() < 12 {
            return Err(CoreError::ProtocolParse(
                "mDNS packet shorter than 12-byte DNS header".to_string(),
            ));
        }

        // RFC 6762 §18: reject queries (QR == 0), non-zero OPCODE, or non-zero RCODE.
        if (pkt[2] & 0x80) == 0 || (pkt[2] & 0x78) != 0 || (pkt[3] & 0x0F) != 0 {
            return Ok(false);
        }

        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
        let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
        let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

        if qdcount > MAX_MDNS_QUESTIONS_PER_PACKET {
            return Err(CoreError::ProtocolParse(format!(
                "mDNS question count {qdcount} exceeds limit of {MAX_MDNS_QUESTIONS_PER_PACKET}"
            )));
        }

        let mut offset = 12;
        for _ in 0..qdcount {
            let (_, next_off) = decode_dns_name(pkt, offset)?;
            let Some(after_question) = next_off.checked_add(4) else {
                return Err(CoreError::ProtocolParse(
                    "DNS question offset overflow".to_string(),
                ));
            };
            if after_question > pkt.len() {
                return Err(CoreError::ProtocolParse(
                    "truncated DNS question".to_string(),
                ));
            }
            offset = after_question;
        }

        let total_rr = ancount
            .saturating_add(nscount)
            .saturating_add(arcount)
            .min(MAX_MDNS_RECORDS_PER_PACKET);
        let mut parsed_records = Vec::with_capacity(total_rr.min(32));

        for _ in 0..total_rr {
            if offset >= pkt.len() {
                break;
            }
            let (rr_name, after_name) = decode_dns_name(pkt, offset)?;
            let Some(rdata_start) = after_name.checked_add(10) else {
                return Err(CoreError::ProtocolParse(
                    "DNS resource record header offset overflow".to_string(),
                ));
            };
            if rdata_start > pkt.len() {
                return Err(CoreError::ProtocolParse(
                    "truncated DNS resource record header".to_string(),
                ));
            }
            let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
            let raw_class = u16::from_be_bytes([pkt[after_name + 2], pkt[after_name + 3]]);
            let rclass = raw_class & 0x7FFF;
            let ttl = u32::from_be_bytes([
                pkt[after_name + 4],
                pkt[after_name + 5],
                pkt[after_name + 6],
                pkt[after_name + 7],
            ]);
            let rdlength = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
            let Some(rdata_end) = rdata_start.checked_add(rdlength) else {
                return Err(CoreError::ProtocolParse(
                    "DNS resource record RDATA length overflow".to_string(),
                ));
            };
            if rdata_end > pkt.len() {
                return Err(CoreError::ProtocolParse(
                    "truncated DNS resource record RDATA".to_string(),
                ));
            }
            offset = rdata_end;

            // RFC 6762 §10.1: ignore TTL == 0 goodbye records and non-IN classes.
            if ttl == 0 || rclass != 1 {
                continue;
            }

            match rtype {
                12 => {
                    // PTR
                    if let Ok((target_instance, _)) = decode_dns_name(pkt, rdata_start) {
                        if is_airplay_or_raop_instance(&target_instance) {
                            parsed_records.push(ParsedMdnsRecord::Ptr(target_instance));
                        }
                    }
                }
                33 => {
                    // SRV: Priority(2) + Weight(2) + Port(2) + Target
                    if rdlength > 6 && is_airplay_or_raop_instance(&rr_name) {
                        let port = u16::from_be_bytes([pkt[rdata_start + 4], pkt[rdata_start + 5]]);
                        let (target_host, _) = decode_dns_name(pkt, rdata_start + 6)?;
                        parsed_records.push(ParsedMdnsRecord::Srv {
                            instance: rr_name,
                            port,
                            target_host,
                        });
                    }
                }
                16 => {
                    // TXT
                    if is_airplay_or_raop_instance(&rr_name) {
                        let mut txts = Vec::new();
                        let mut txt_bytes = 0usize;
                        let mut pos = rdata_start;
                        while pos < rdata_end {
                            let slen = pkt[pos] as usize;
                            pos += 1;
                            if pos + slen > rdata_end {
                                break;
                            }
                            if slen > 0 {
                                if txts.len() >= MAX_MDNS_TXT_ENTRIES_PER_INSTANCE
                                    || txt_bytes.saturating_add(slen)
                                        > MAX_MDNS_TXT_BYTES_PER_INSTANCE
                                {
                                    break;
                                }
                                let s = String::from_utf8_lossy(&pkt[pos..pos + slen]).into_owned();
                                if txt_bytes.saturating_add(s.len())
                                    > MAX_MDNS_TXT_BYTES_PER_INSTANCE
                                {
                                    break;
                                }
                                txt_bytes += s.len();
                                txts.push(s);
                            }
                            pos += slen;
                        }
                        parsed_records.push(ParsedMdnsRecord::Txt {
                            instance: rr_name,
                            entries: txts,
                        });
                    }
                }
                1 => {
                    // A record (IPv4)
                    if rdlength == 4 {
                        let ip = Ipv4Addr::new(
                            pkt[rdata_start],
                            pkt[rdata_start + 1],
                            pkt[rdata_start + 2],
                            pkt[rdata_start + 3],
                        );
                        if !ip.is_unspecified() {
                            parsed_records.push(ParsedMdnsRecord::A { host: rr_name, ip });
                        }
                    }
                }
                28 => {
                    // AAAA record (IPv6)
                    if rdlength == 16 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&pkt[rdata_start..rdata_end]);
                        let ip = Ipv6Addr::from(octets);
                        if !ip.is_unspecified() {
                            parsed_records.push(ParsedMdnsRecord::Aaaa { host: rr_name, ip });
                        }
                    }
                }
                _ => {}
            }
        }

        for rec in parsed_records {
            match rec {
                ParsedMdnsRecord::Ptr(target_instance) => {
                    let _ = self.record_instance(&target_instance, fallback_ip, false);
                }
                ParsedMdnsRecord::Srv {
                    instance,
                    port,
                    target_host,
                } => {
                    if self.record_instance(&instance, fallback_ip, true) {
                        let key = normalize_dns_key(&instance);
                        let clean_target = target_host.trim_end_matches('.').to_string();
                        if self.srv_records.contains_key(&key)
                            || self.srv_records.len() < MAX_MDNS_CACHED_INSTANCES
                        {
                            self.srv_records.insert(key, (port, clean_target));
                        }
                    }
                }
                ParsedMdnsRecord::Txt { instance, entries } => {
                    if self.record_instance(&instance, fallback_ip, true) {
                        let key = normalize_dns_key(&instance);
                        if self.txt_records.contains_key(&key)
                            || self.txt_records.len() < MAX_MDNS_CACHED_INSTANCES
                        {
                            self.txt_records.insert(key, entries);
                        }
                    }
                }
                ParsedMdnsRecord::A { host, ip } => {
                    let host_key = normalize_dns_key(&host);
                    if let Some(&existing) = self.a_records.get(&host_key) {
                        if ip_quality(IpAddr::V4(ip)) >= ip_quality(IpAddr::V4(existing)) {
                            self.a_records.insert(host_key, ip);
                        }
                    } else if self.a_records.len() < MAX_MDNS_CACHED_HOSTS {
                        self.a_records.insert(host_key, ip);
                    }
                }
                ParsedMdnsRecord::Aaaa { host, ip } => {
                    let host_key = normalize_dns_key(&host);
                    if let Some(&existing) = self.aaaa_records.get(&host_key) {
                        if ip_quality(IpAddr::V6(ip)) >= ip_quality(IpAddr::V6(existing)) {
                            self.aaaa_records.insert(host_key, ip);
                        }
                    } else if self.aaaa_records.len() < MAX_MDNS_CACHED_HOSTS {
                        self.aaaa_records.insert(host_key, ip);
                    }
                }
            }
        }

        Ok(true)
    }

    fn record_instance(
        &mut self,
        full_instance: &str,
        fallback_ip: IpAddr,
        authoritative: bool,
    ) -> bool {
        let key = normalize_dns_key(full_instance);
        let clean_display = full_instance.trim_end_matches('.').to_string();
        if let Some(existing) = self.instances.get_mut(&key) {
            if authoritative {
                if !existing.has_authoritative_rr
                    || ip_quality(fallback_ip) >= ip_quality(existing.fallback_ip)
                {
                    existing.fallback_ip = fallback_ip;
                }
                existing.has_authoritative_rr = true;
            } else if !existing.has_authoritative_rr
                && ip_quality(fallback_ip) > ip_quality(existing.fallback_ip)
            {
                existing.fallback_ip = fallback_ip;
            }
            return true;
        }

        if self.instances.len() >= MAX_MDNS_CACHED_INSTANCES {
            if !authoritative {
                return false;
            }
            // Prefer authoritative SRV/TXT instances over unverified PTR-only stubs when full.
            let evict_key = self
                .instances
                .iter()
                .find(|(_, meta)| !meta.has_authoritative_rr)
                .map(|(k, _)| k.clone());
            let Some(victim) = evict_key else {
                return false;
            };
            self.instances.remove(&victim);
            self.srv_records.remove(&victim);
            self.txt_records.remove(&victim);
        }

        self.instances.insert(
            key,
            CachedMdnsInstance {
                display_full_name: clean_display,
                fallback_ip,
                has_authoritative_rr: authoritative,
            },
        );
        true
    }

    /// Materializes merged [`DiscoveredDevice`] entries from all accumulated response packets.
    pub fn materialize_devices(&self) -> Vec<DiscoveredDevice> {
        let mut candidates: Vec<(DiscoveredDevice, InstanceMergeMeta)> =
            Vec::with_capacity(self.instances.len());

        for (inst_key, inst_meta) in &self.instances {
            let is_airplay = inst_key.ends_with("._airplay._tcp.local");
            let short_instance = strip_service_suffix(&inst_meta.display_full_name);

            let srv = self.srv_records.get(inst_key);
            let has_srv = srv.is_some();
            let (port, host_target) = match srv {
                Some((p, h)) => (*p, Some(h.as_str()).filter(|s| !s.is_empty())),
                None => (DEFAULT_AIRPLAY_PORT, None),
            };

            // Strictly match SRV target host (lowercased per RFC 1035/6762) against cached
            // A / AAAA records. Never pull an arbitrary unrelated host's A record.
            let resolved_ip = host_target.and_then(|host| {
                let host_key = normalize_dns_key(host);
                self.a_records
                    .get(&host_key)
                    .copied()
                    .map(IpAddr::V4)
                    .or_else(|| self.aaaa_records.get(&host_key).copied().map(IpAddr::V6))
            });
            let has_resolved_ip = resolved_ip.is_some();
            let ip = resolved_ip.unwrap_or(inst_meta.fallback_ip);

            let txts = self.txt_records.get(inst_key);
            let has_txt = txts.is_some_and(|entries| !entries.is_empty());
            let txt_slice = txts.map(Vec::as_slice).unwrap_or(&[]);

            let dev = DiscoveredDevice::from_txt(short_instance, host_target, ip, port, txt_slice);
            let meta = InstanceMergeMeta {
                is_airplay,
                has_srv,
                has_resolved_ip,
                has_txt,
                has_mac_id: is_mac_device_id(&dev.id),
            };
            candidates.push((dev, meta));
        }

        candidates.sort_by(|(dev_a, meta_a), (dev_b, meta_b)| {
            meta_a
                .sort_key()
                .cmp(&meta_b.sort_key())
                .then_with(|| dev_a.id.cmp(&dev_b.id))
                .then_with(|| dev_a.name.cmp(&dev_b.name))
        });

        let mut merged: Vec<(DiscoveredDevice, InstanceMergeMeta)> = Vec::new();
        for (cand_dev, cand_meta) in candidates {
            if let Some((existing_dev, existing_meta)) =
                merged.iter_mut().find(|(ex_dev, ex_meta)| {
                    devices_match_for_merge(ex_dev, ex_meta, &cand_dev, &cand_meta)
                })
            {
                let preserve_ip = existing_meta.has_resolved_ip && !cand_meta.has_resolved_ip;
                let preserve_srv = existing_meta.has_srv && !cand_meta.has_srv;
                let preserve_airplay_port =
                    existing_meta.is_airplay && existing_meta.has_srv && !cand_meta.is_airplay;
                let saved_ip = existing_dev.ip;
                let saved_port = existing_dev.port;
                let saved_host = existing_dev.host_name.clone();

                existing_dev.merge_from(&cand_dev);

                if preserve_ip {
                    existing_dev.ip = saved_ip;
                }
                if preserve_srv {
                    existing_dev.port = saved_port;
                    existing_dev.host_name = saved_host;
                } else if preserve_airplay_port {
                    existing_dev.port = saved_port;
                }

                existing_meta.is_airplay |= cand_meta.is_airplay;
                existing_meta.has_srv |= cand_meta.has_srv;
                existing_meta.has_resolved_ip |= cand_meta.has_resolved_ip;
                existing_meta.has_txt |= cand_meta.has_txt;
                existing_meta.has_mac_id = is_mac_device_id(&existing_dev.id);
            } else {
                merged.push((cand_dev, cand_meta));
            }
        }

        let mut devices: Vec<DiscoveredDevice> = merged.into_iter().map(|(d, _)| d).collect();
        devices.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.name.cmp(&b.name)));
        devices
    }
}

fn devices_match_for_merge(
    existing: &DiscoveredDevice,
    existing_meta: &InstanceMergeMeta,
    cand: &DiscoveredDevice,
    cand_meta: &InstanceMergeMeta,
) -> bool {
    if !existing.id.is_empty() && existing.id.eq_ignore_ascii_case(&cand.id) {
        return true;
    }
    if is_mac_device_id(&existing.id) && is_mac_device_id(&cand.id) {
        return false;
    }

    let same_name = !is_placeholder_name(&existing.name)
        && !is_placeholder_name(&cand.name)
        && existing.name.eq_ignore_ascii_case(&cand.name);
    let same_host = !is_placeholder_host_name(&existing.host_name)
        && !is_placeholder_host_name(&cand.host_name)
        && normalize_dns_key(&existing.host_name) == normalize_dns_key(&cand.host_name);
    let same_ip = !existing.ip.is_unspecified() && existing.ip == cand.ip;

    if same_ip && (same_name || same_host) {
        return true;
    }
    if (!existing_meta.has_resolved_ip || !cand_meta.has_resolved_ip) && (same_name || same_host) {
        return true;
    }
    if same_host && existing.port == cand.port {
        return true;
    }

    false
}

/// Parses an RFC 6762 mDNS response packet (`PTR`, `SRV`, `TXT`, `A`, `AAAA`) into
/// [`DiscoveredDevice`] entries. Non-response packets (`QR == 0`, e.g. queries with Known-Answer
/// records) and `TTL == 0` goodbye records are ignored.
pub fn parse_mdns_response_packet(
    pkt: &[u8],
    fallback_ip: IpAddr,
) -> Result<Vec<DiscoveredDevice>, CoreError> {
    let mut cache = MdnsRecordCache::new();
    cache.ingest_packet(pkt, fallback_ip)?;
    Ok(cache.materialize_devices())
}

fn is_airplay_or_raop_instance(full: &str) -> bool {
    let lower = full.trim_end_matches('.').to_ascii_lowercase();
    (lower.ends_with("._airplay._tcp.local") && lower.len() > "._airplay._tcp.local".len())
        || (lower.ends_with("._raop._tcp.local") && lower.len() > "._raop._tcp.local".len())
}

fn strip_service_suffix(full: &str) -> &str {
    for suffix in [
        "._airplay._tcp.local.",
        "._airplay._tcp.local",
        "._raop._tcp.local.",
        "._raop._tcp.local",
    ] {
        if full.len() >= suffix.len()
            && full[full.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            return &full[..full.len() - suffix.len()];
        }
    }
    full
}

/// Wire-encodes a DNS domain name into `buf` per RFC 1035 §2.3.4, rejecting labels longer than
/// `63` bytes or names whose wire encoding exceeds `255` bytes without modifying `buf`.
pub fn try_encode_dns_name(buf: &mut Vec<u8>, name: &str) -> Result<(), CoreError> {
    let mut wire_len = 1usize; // terminating root 0x00
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        if bytes.len() > MAX_DNS_LABEL_BYTES {
            return Err(CoreError::InvalidArgument(format!(
                "DNS label length {} exceeds RFC 1035 maximum of {MAX_DNS_LABEL_BYTES} bytes",
                bytes.len()
            )));
        }
        wire_len = wire_len.saturating_add(1 + bytes.len());
        if wire_len > MAX_DNS_WIRE_NAME_BYTES {
            return Err(CoreError::InvalidArgument(format!(
                "DNS wire name length exceeds RFC 1035 maximum of {MAX_DNS_WIRE_NAME_BYTES} bytes"
            )));
        }
    }

    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0);
    Ok(())
}

/// Wire-encodes a valid RFC 1035 DNS domain name into `buf`.
///
/// # Panics
///
/// Panics if any label exceeds `63` bytes or the encoded wire name exceeds `255` bytes (instead
/// of silently truncating `label.len() as u8`). Callers encoding untrusted names should use
/// [`try_encode_dns_name`].
pub fn encode_dns_name(buf: &mut Vec<u8>, name: &str) {
    if let Err(err) = try_encode_dns_name(buf, name) {
        panic!("invalid DNS name for encode_dns_name: {err}");
    }
}

pub fn decode_dns_name(pkt: &[u8], start_offset: usize) -> Result<(String, usize), CoreError> {
    let mut labels = Vec::new();
    let mut pos = start_offset;
    let mut next_offset = None;
    let mut jumps = 0;
    let mut wire_len = 0usize;

    loop {
        if pos >= pkt.len() {
            return Err(CoreError::ProtocolParse(
                "DNS name extends past packet boundary".to_string(),
            ));
        }
        let len = pkt[pos];
        if len == 0 {
            wire_len = wire_len.saturating_add(1);
            if wire_len > MAX_DNS_WIRE_NAME_BYTES {
                return Err(CoreError::ProtocolParse(
                    "DNS name exceeds RFC 1035 255-byte maximum wire length".to_string(),
                ));
            }
            if next_offset.is_none() {
                next_offset = Some(pos + 1);
            }
            break;
        }
        let label_type = len & 0xC0;
        if label_type == 0xC0 {
            if pos + 1 >= pkt.len() {
                return Err(CoreError::ProtocolParse(
                    "truncated DNS compression pointer".to_string(),
                ));
            }
            if next_offset.is_none() {
                next_offset = Some(pos + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return Err(CoreError::ProtocolParse(
                    "invalid DNS compression pointer target".to_string(),
                ));
            }
            pos = ptr;
            jumps += 1;
            if jumps > 16 {
                return Err(CoreError::ProtocolParse(
                    "DNS compression pointer cycle detected".to_string(),
                ));
            }
            continue;
        }
        if label_type != 0x00 {
            return Err(CoreError::ProtocolParse(format!(
                "unsupported reserved DNS label type 0x{label_type:02x}"
            )));
        }

        let label_len = len as usize;
        wire_len = wire_len.saturating_add(1 + label_len);
        // Reserve 1 byte for the terminating root NUL label so total wire length stays <= 255.
        if wire_len >= MAX_DNS_WIRE_NAME_BYTES {
            return Err(CoreError::ProtocolParse(
                "DNS name exceeds RFC 1035 255-byte maximum wire length".to_string(),
            ));
        }
        pos += 1;
        if pos + label_len > pkt.len() {
            return Err(CoreError::ProtocolParse(
                "DNS label exceeds packet boundary".to_string(),
            ));
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..pos + label_len]).into_owned());
        pos += label_len;
    }

    Ok((labels.join("."), next_offset.unwrap_or(pos + 1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airplay2::http::HttpByteDecoder;
    use crate::bplist::encode_bplist;

    #[test]
    fn test_sans_io_get_info_request_and_response_parsing() {
        let req_bytes = build_get_info_request("192.0.2.55:7000");
        let req_text = String::from_utf8(req_bytes).expect("utf8");
        assert!(req_text.starts_with("GET /info RTSP/1.0\r\n"));
        assert!(req_text.contains("Host: 192.0.2.55:7000\r\n"));
        assert!(req_text.ends_with("Content-Length: 0\r\n\r\n"));

        let mut root_map = BTreeMap::new();
        root_map.insert(
            "deviceID".to_string(),
            BplistValue::String("AA:BB:CC:11:22:33".to_string()),
        );
        root_map.insert(
            "name".to_string(),
            BplistValue::String("Studio Apple TV".to_string()),
        );
        root_map.insert(
            "model".to_string(),
            BplistValue::String("AppleTV11,1".to_string()),
        );
        root_map.insert(
            "features".to_string(),
            BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
        );
        let bplist = encode_bplist(&BplistValue::Dict(root_map));

        let mut raw_resp = format!(
            "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            bplist.len()
        )
        .into_bytes();
        raw_resp.extend_from_slice(&bplist);

        let mut dec = HttpByteDecoder::new();
        dec.feed(&raw_resp);
        let msg = dec.next_message().expect("decode").expect("http msg");
        let dev = parse_get_info_http_message(&msg, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)), 7000)
            .expect("parse get info");
        assert_eq!(dev.id, "AA:BB:CC:11:22:33");
        assert_eq!(dev.name, "Studio Apple TV");
        assert!(dev.can_screen_mirror());
        assert!(dev.is_supported_screen_receiver());
        assert_eq!(dev.discovery_source, DiscoverySource::DirectIpGetInfo);
    }

    #[test]
    fn test_macos_receiver_detection_covers_intel_apple_silicon_and_never_false_positives_tvs() {
        // 1. macOS Apple Silicon advertisement (Mac14,2 with bit 7 SCREEN_MIRRORING set)
        let mac_laptop = DiscoveredDevice {
            id: "02:AA:BB:CC:DD:02".to_string(),
            name: "Laptop-14".to_string(),
            host_name: "Laptop-14.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62)),
            port: 7000,
            model: "Mac14,2".to_string(),
            features: AirPlayFeatures(4_041_787_006_739_533_781),
            status_flags: AirPlayStatusFlags(516),
            public_key_hex: Some(
                "2222222222222222222222222222222222222222222222222222222222222222".to_string(),
            ),
            pairing_id: Some("00000000-0000-0000-0000-02aabbccdd02".to_string()),
            source_version: Some("1005.13.1".to_string()),
            max_display_mode: None,
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::MdnsMulticast,
        };
        assert!(mac_laptop.can_screen_mirror());
        assert!(mac_laptop.is_macos_receiver());
        assert!(!mac_laptop.is_supported_screen_receiver());

        // 2. Comprehensive Intel, M1 product-line, Apple Silicon unified (M2/M3/M4/M5+), and VM Macs
        for mac_model in [
            "MacBookAir10,1",
            "MacBookAir9,1",
            "MacBookPro18,3",
            "MacBookPro16,1",
            "MacBook10,1",
            "iMac21,1",
            "iMacPro1,1",
            "Macmini9,1",
            "MacStudio1,1",
            "MacPro7,1",
            "Xserve3,1",
            "VirtualMac2,1",
            "Mac13,1",
            "Mac13,2",
            "Mac14,2",
            "Mac14,15",
            "Mac15,12",
            "Mac16,1",
            "Mac16,12",
            "Mac17,1",
            "mac14,2",
            " MAC15,3 ",
            "Mac",
            "macOS",
        ] {
            let mut dev = mac_laptop.clone();
            dev.model = mac_model.to_string();
            dev.name = "Neutral Name".to_string();
            dev.host_name = "neutral-host.local".to_string();
            assert!(
                is_macos_model(mac_model),
                "expected is_macos_model({mac_model:?}) == true"
            );
            assert!(
                dev.is_macos_receiver(),
                "expected is_macos_receiver() == true for model {mac_model:?}"
            );
            assert!(!dev.is_supported_screen_receiver());
        }

        // 3. Positive non-Mac TVs, Apple TVs, HomePods, and DemoLoopbackReceiver must NEVER match
        for tv_model in [
            "AppleTV5,3",
            "AppleTV6,2",
            "AppleTV11,1",
            "AppleTV14,1",
            "J305AP",
            "AudioAccessory5,1",
            "AirPort10,115",
            "Roku",
            "Roku4640X",
            "LG",
            "LG webOS TV",
            "OLED65C3PUA",
            "Samsung",
            "QN65QN90AAFXZA",
            "Sony",
            "BRAVIA 4K VH2",
            "Vizio",
            "VIZIO V505-J09",
            "ThrowBeamDemo1,1",
            "ThrowBeamLoopback",
            "ThrowBeamLoopback1,1",
            "MacroVisionTV1,1",
        ] {
            let mut dev = mac_laptop.clone();
            dev.model = tv_model.to_string();
            dev.name = "Living Room".to_string();
            dev.host_name = "Living-Room.local".to_string();
            assert!(
                !is_macos_model(tv_model),
                "expected is_macos_model({tv_model:?}) == false"
            );
            assert!(
                !dev.is_macos_receiver(),
                "expected is_macos_receiver() == false for model {tv_model:?}"
            );
            assert!(dev.is_supported_screen_receiver());
        }

        // Audio-only HomePod (no SCREEN_MIRRORING bit 7): not macOS, and not a screen receiver
        let mut homepod = mac_laptop.clone();
        homepod.model = "AudioAccessory5,1".to_string();
        homepod.name = "Kitchen HomePod".to_string();
        homepod.host_name = "Kitchen-HomePod.local".to_string();
        homepod.features = AirPlayFeatures(AirPlayFeatures::AUDIO | AirPlayFeatures::AUDIO_ALAC);
        assert!(!homepod.is_macos_receiver());
        assert!(!homepod.is_supported_screen_receiver());
    }

    #[test]
    fn test_raop_airplay_merge_order_and_unknown_model_fallback_safety() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62));

        // Order A: _raop._tcp with am=Mac14,2 arrives first, _airplay._tcp missing model arrives second
        let mut raop_first = DiscoveredDevice::from_txt(
            "02AABBCCDD02@MBP-16",
            Some("MBP-16.local."),
            ip,
            7000,
            &[
                "am=Mac14,2".to_string(),
                "ft=0x4A7FDFD5,0x38176FDE".to_string(),
            ],
        );
        let airplay_no_model = DiscoveredDevice::from_txt(
            "MBP-16",
            Some("MBP-16.local."),
            ip,
            7000,
            &[
                "deviceid=02:AA:BB:CC:DD:02".to_string(),
                "features=0x4A7FDFD5,0x38176FDE".to_string(),
            ],
        );
        raop_first.merge_from(&airplay_no_model);
        assert_eq!(raop_first.model, "Mac14,2");
        assert!(raop_first.is_macos_receiver());
        assert!(!raop_first.is_supported_screen_receiver());

        // Order B: _airplay._tcp missing model arrives first, _raop._tcp with am=Mac14,2 arrives second
        let mut airplay_first = airplay_no_model.clone();
        airplay_first.merge_from(&raop_first);
        assert_eq!(airplay_first.model, "Mac14,2");
        assert!(airplay_first.is_macos_receiver());

        // Fallback when TXT completely omits model/am: unambiguous Mac names/hosts match, real TVs never do
        assert!(airplay_no_model.is_macos_receiver());
        let mbp_unknown = DiscoveredDevice::from_txt(
            "Studio MacBook Pro",
            Some("Studio-MacBook-Pro.local."),
            ip,
            7000,
            &["features=0x4A7FDFD5,0x38176FDE".to_string()],
        );
        assert!(mbp_unknown.is_macos_receiver());

        // Generic non-Mac laptop names without a macOS model must not false-positive
        let generic_laptop = DiscoveredDevice::from_txt(
            "Studio Laptop",
            Some("Studio-Laptop.local."),
            ip,
            7000,
            &["features=0x4A7FDFD5,0x38176FDE".to_string()],
        );
        assert!(!generic_laptop.is_macos_receiver());

        // Numeric tvOS osvers (e.g. "27.2") with Unknown model must NEVER false-positive a real TV
        let tv_unknown_model = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            7000,
            &[
                "deviceid=02:AA:BB:CC:DD:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "osvers=27.2".to_string(),
            ],
        );
        assert!(!tv_unknown_model.is_macos_receiver());
        assert!(tv_unknown_model.is_supported_screen_receiver());
    }

    #[test]
    fn test_get_info_audio_formats_and_live_apple_tv_11_1_tvos_27_2_supported_formats() {
        use crate::airplay2::audio::{
            AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
            AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO,
        };

        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));

        // 1. Classic `audioFormats` array advertising 48 kHz ALAC (0x100000) on `type = 96`
        let mut root_alac48 = BTreeMap::new();
        root_alac48.insert(
            "deviceID".to_string(),
            BplistValue::String("02:AA:BB:CC:DD:01".to_string()),
        );
        root_alac48.insert(
            "model".to_string(),
            BplistValue::String("AppleTV14,1".to_string()),
        );
        root_alac48.insert(
            "audioFormats".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(96)),
                (
                    "audioOutputFormats".to_string(),
                    BplistValue::UInt(
                        AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO
                            | AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
                    ),
                ),
            ]))]),
        );
        let dev_alac48 =
            parse_get_info_response(&encode_bplist(&BplistValue::Dict(root_alac48)), ip, 7000)
                .expect("parse 48k ALAC /info");
        assert!(dev_alac48.supports_48khz_alac());
        assert_eq!(
            dev_alac48.preferred_realtime_audio_format(),
            RealtimeAudioFormat::Alac48kHz16BitStereo
        );
        assert_eq!(dev_alac48.preferred_realtime_sample_rate(), 48_000);

        // 2. Receiver advertising `0x8000` (`PCM_48KHz_16Bit_Stereo`) on `type = 96` without `0x100000`
        let mut root_pcm48 = BTreeMap::new();
        root_pcm48.insert(
            "audioFormats".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("type".to_string(), BplistValue::UInt(96)),
                (
                    "audioInputFormats".to_string(),
                    BplistValue::UInt(
                        AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO
                            | AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
                    ),
                ),
            ]))]),
        );
        let dev_pcm48 =
            parse_get_info_response(&encode_bplist(&BplistValue::Dict(root_pcm48)), ip, 7000)
                .expect("parse 48k LPCM /info");
        assert!(!dev_pcm48.supports_48khz_alac());
        assert!(dev_pcm48.supports_48khz_pcm());
        assert_eq!(
            dev_pcm48.preferred_realtime_audio_format(),
            RealtimeAudioFormat::Pcm48kHz16BitStereo
        );
        assert_eq!(dev_pcm48.preferred_realtime_sample_rate(), 48_000);

        // 3. Legacy receiver advertising 44.1 kHz only on `type = 96` and 48 kHz only on `type = 103` (buffered)
        let mut root_44k_only = BTreeMap::new();
        root_44k_only.insert(
            "audioFormats".to_string(),
            BplistValue::Array(vec![
                BplistValue::Dict(BTreeMap::from([
                    ("type".to_string(), BplistValue::UInt(96)),
                    (
                        "audioOutputFormats".to_string(),
                        BplistValue::UInt(AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO),
                    ),
                ])),
                BplistValue::Dict(BTreeMap::from([
                    ("type".to_string(), BplistValue::UInt(103)),
                    (
                        "audioOutputFormats".to_string(),
                        BplistValue::UInt(AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO),
                    ),
                ])),
            ]),
        );
        let dev_44k =
            parse_get_info_response(&encode_bplist(&BplistValue::Dict(root_44k_only)), ip, 7000)
                .expect("parse 44.1k-only /info");
        assert!(!dev_44k.supports_48khz_alac());
        assert_eq!(
            dev_44k.preferred_realtime_audio_format(),
            RealtimeAudioFormat::Alac44kHz16BitStereo
        );
        assert_eq!(dev_44k.preferred_realtime_sample_rate(), 44_100);

        // 4. Exact live `AppleTV11,1` (`tvOS 27.2.1` / `AirTunes/1005.13.2`, `24K157`) `GET /info`
        //    response: `supportedFormats.{audioStream, screenStream} = 21235712 (0x0144_0800)` (44.1 kHz
        //    ONLY), while `bufferStream = -577021992844656640 (0xF7FE_018E_00E8_0000)` and
        //    `supportedAudioFormatsExtended.bufferStream` carry `streamType = 103` buffered 24-bit
        //    48 kHz (`bit 21 = 0x200000`). `bufferStream` MUST NEVER leak into `type = 96`!
        let mut live_tvos27 = BTreeMap::new();
        live_tvos27.insert(
            "deviceID".to_string(),
            BplistValue::String("02:AA:BB:CC:DD:01".to_string()),
        );
        live_tvos27.insert(
            "name".to_string(),
            BplistValue::String("Living Room".to_string()),
        );
        live_tvos27.insert(
            "model".to_string(),
            BplistValue::String("AppleTV11,1".to_string()),
        );
        live_tvos27.insert(
            "sourceVersion".to_string(),
            BplistValue::String("1005.13.2".to_string()),
        );
        live_tvos27.insert(
            "keepAliveSendStatsAsBody".to_string(),
            BplistValue::Bool(true),
        );
        live_tvos27.insert(
            "displays".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("width".to_string(), BplistValue::UInt(1920)),
                ("height".to_string(), BplistValue::UInt(1080)),
                ("refreshRate".to_string(), BplistValue::UInt(60)),
            ]))]),
        );
        live_tvos27.insert(
            "supportedFormats".to_string(),
            BplistValue::Dict(BTreeMap::from([
                ("audioStream".to_string(), BplistValue::UInt(21_235_712)),
                ("screenStream".to_string(), BplistValue::UInt(21_235_712)),
                ("lowLatencyAudioStream".to_string(), BplistValue::UInt(0)),
                (
                    "bufferStream".to_string(),
                    BplistValue::Int(-577_021_992_844_656_640),
                ),
            ])),
        );
        live_tvos27.insert(
            "supportedAudioFormatsExtended".to_string(),
            BplistValue::Dict(BTreeMap::from([(
                "bufferStream".to_string(),
                BplistValue::Array(
                    [
                        71u64, 72, 73, 74, 75, 19, 21, 22, 23, 25, 33, 34, 35, 39, 40, 41, 42, 49,
                        50, 51, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 65, 66, 70,
                    ]
                    .into_iter()
                    .map(BplistValue::UInt)
                    .collect(),
                ),
            )])),
        );
        let probed_live =
            parse_get_info_response(&encode_bplist(&BplistValue::Dict(live_tvos27)), ip, 7000)
                .expect("parse live tvOS 27.2.1 /info");
        assert_eq!(probed_live.realtime_audio_formats, 0x0144_0800);
        assert!(!probed_live.supports_48khz_alac());
        assert!(!probed_live.supports_48khz_pcm());
        assert_eq!(
            probed_live.preferred_realtime_audio_format(),
            RealtimeAudioFormat::Alac44kHz16BitStereo
        );
        assert_eq!(probed_live.preferred_realtime_sample_rate(), 44_100);

        let mut mdns_dev = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            ip,
            7000,
            &[
                "deviceid=02:AA:BB:CC:DD:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        assert_eq!(mdns_dev.realtime_audio_formats, 0);
        mdns_dev.merge_from(&probed_live);
        assert_eq!(mdns_dev.realtime_audio_formats, 0x0144_0800);
        assert!(!mdns_dev.supports_48khz_alac());
        assert!(mdns_dev.keep_alive_send_stats_as_body);
        assert_eq!(mdns_dev.max_display_mode, Some((1920, 1080, 60)));
        assert_eq!(mdns_dev.preferred_realtime_sample_rate(), 44_100);

        // 5. Modern receiver advertising `0x100000` (`bit 20`) on `supportedFormats.screenStream`
        //    or `supportedAudioFormatsExtended.screenStream` DOES negotiate native `48,000 Hz`!
        let mut root_sf_48 = BTreeMap::new();
        root_sf_48.insert(
            "supportedFormats".to_string(),
            BplistValue::Dict(BTreeMap::from([(
                "screenStream".to_string(),
                BplistValue::UInt(0x0144_0800 | AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO),
            )])),
        );
        let dev_sf_48 =
            parse_get_info_response(&encode_bplist(&BplistValue::Dict(root_sf_48)), ip, 7000)
                .expect("parse screenStream 48k /info");
        assert!(dev_sf_48.supports_48khz_alac());
        assert_eq!(
            dev_sf_48.preferred_realtime_audio_format(),
            RealtimeAudioFormat::Alac48kHz16BitStereo
        );
        assert_eq!(dev_sf_48.preferred_realtime_sample_rate(), 48_000);

        let mut root_ext_48 = BTreeMap::new();
        root_ext_48.insert(
            "supportedAudioFormatsExtended".to_string(),
            BplistValue::Dict(BTreeMap::from([(
                "screenStream".to_string(),
                BplistValue::Array(vec![
                    BplistValue::UInt(18), // 0x40000 ALAC 44.1k 16-bit
                    BplistValue::UInt(20), // 0x100000 ALAC 48k 16-bit
                    BplistValue::UInt(71), // >63 Atmos bit ignored safely
                ]),
            )])),
        );
        let dev_ext_48 =
            parse_get_info_response(&encode_bplist(&BplistValue::Dict(root_ext_48)), ip, 7000)
                .expect("parse extended screenStream 48k /info");
        assert!(dev_ext_48.supports_48khz_alac());
        assert_eq!(dev_ext_48.preferred_realtime_sample_rate(), 48_000);
    }

    #[test]
    fn test_mixed_case_service_suffix_and_whitespace_get_info_name_never_leak_airplay() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));

        assert_eq!(
            strip_service_suffix("Living Room._AirPlay._tcp.local."),
            "Living Room"
        );
        assert_eq!(
            strip_service_suffix("Bedroom._AIRPLAY._TCP.LOCAL"),
            "Bedroom"
        );
        assert_eq!(
            strip_service_suffix("02AABBCCDD01@Kitchen._RAOP._tcp.local."),
            "02AABBCCDD01@Kitchen"
        );

        let mut root_blank = BTreeMap::new();
        root_blank.insert(
            "deviceID".to_string(),
            BplistValue::String("02:AA:BB:CC:DD:01".to_string()),
        );
        root_blank.insert("name".to_string(), BplistValue::String("   ".to_string()));
        let dev_blank =
            parse_get_info_response(&encode_bplist(&BplistValue::Dict(root_blank)), ip, 7000)
                .expect("parse blank name /info");
        assert_eq!(dev_blank.name, "Wireless Display");
        assert_eq!(dev_blank.host_name, "Wireless-Display.local");
        assert!(!dev_blank.name.to_ascii_lowercase().contains("airplay"));
    }

    fn build_dns_header(
        flags: u16,
        qdcount: u16,
        ancount: u16,
        nscount: u16,
        arcount: u16,
    ) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(256);
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ID
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&qdcount.to_be_bytes());
        pkt.extend_from_slice(&ancount.to_be_bytes());
        pkt.extend_from_slice(&nscount.to_be_bytes());
        pkt.extend_from_slice(&arcount.to_be_bytes());
        pkt
    }

    fn append_dns_question(pkt: &mut Vec<u8>, name: &str, qtype: u16, qclass: u16) {
        encode_dns_name(pkt, name);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
    }

    fn append_ptr_rr(pkt: &mut Vec<u8>, service: &str, target: &str, ttl: u32) {
        encode_dns_name(pkt, service);
        pkt.extend_from_slice(&12u16.to_be_bytes()); // PTR
        pkt.extend_from_slice(&0x0001u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&ttl.to_be_bytes());
        let mut rdata = Vec::new();
        encode_dns_name(&mut rdata, target);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
    }

    fn append_srv_rr(pkt: &mut Vec<u8>, instance: &str, port: u16, target: &str, ttl: u32) {
        encode_dns_name(pkt, instance);
        pkt.extend_from_slice(&33u16.to_be_bytes()); // SRV
        pkt.extend_from_slice(&0x8001u16.to_be_bytes()); // IN + cache-flush
        pkt.extend_from_slice(&ttl.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
        rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
        rdata.extend_from_slice(&port.to_be_bytes());
        encode_dns_name(&mut rdata, target);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
    }

    fn append_txt_rr(pkt: &mut Vec<u8>, instance: &str, entries: &[&str], ttl: u32) {
        encode_dns_name(pkt, instance);
        pkt.extend_from_slice(&16u16.to_be_bytes()); // TXT
        pkt.extend_from_slice(&0x8001u16.to_be_bytes()); // IN + cache-flush
        pkt.extend_from_slice(&ttl.to_be_bytes());
        let mut rdata = Vec::new();
        for entry in entries {
            rdata.push(entry.len() as u8);
            rdata.extend_from_slice(entry.as_bytes());
        }
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
    }

    fn append_a_rr(pkt: &mut Vec<u8>, host: &str, ip: Ipv4Addr, ttl: u32) {
        encode_dns_name(pkt, host);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // A
        pkt.extend_from_slice(&0x8001u16.to_be_bytes()); // IN + cache-flush
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip.octets());
    }

    fn append_aaaa_rr(pkt: &mut Vec<u8>, host: &str, ip: Ipv6Addr, ttl: u32) {
        encode_dns_name(pkt, host);
        pkt.extend_from_slice(&28u16.to_be_bytes()); // AAAA
        pkt.extend_from_slice(&0x8001u16.to_be_bytes()); // IN + cache-flush
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&ip.octets());
    }

    #[test]
    fn test_mdns_query_is_qm_with_qu_bit_zero() {
        let pkt = build_mdns_ptr_query(&["_airplay._tcp.local", "_raop._tcp.local"]);
        assert!(pkt.len() >= 12);
        assert_eq!(u16::from_be_bytes([pkt[0], pkt[1]]), 0); // ID
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 0); // Flags: QR=0, OPCODE=0
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 2); // QDCOUNT = 2
        assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 0); // ANCOUNT = 0
        assert_eq!(u16::from_be_bytes([pkt[8], pkt[9]]), 0); // NSCOUNT = 0
        assert_eq!(u16::from_be_bytes([pkt[10], pkt[11]]), 0); // ARCOUNT = 0

        let mut offset = 12;
        for expected_svc in ["_airplay._tcp.local", "_raop._tcp.local"] {
            let (name, next) = decode_dns_name(&pkt, offset).expect("decode question name");
            assert_eq!(name, expected_svc);
            let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
            let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
            assert_eq!(qtype, 12, "expected PTR QTYPE (12)");
            assert_eq!(
                qclass, 0x0001,
                "expected QM QCLASS=0x0001 (IN with QU=0, never 0x8001)"
            );
            assert_eq!(qclass & 0x8000, 0, "QU bit must be 0");
            offset = next + 4;
        }
        assert_eq!(offset, pkt.len());
    }

    #[test]
    fn test_mdns_ignores_qr0_query_with_known_answers() {
        // Another host on :5353 sending an RFC 6762 §7.1 Known-Answer Suppression query (QR = 0, ANCOUNT > 0).
        let mut query_with_ka = build_dns_header(0x0000, 1, 4, 0, 0);
        append_dns_question(&mut query_with_ka, "_airplay._tcp.local", 12, 0x0001);
        append_ptr_rr(
            &mut query_with_ka,
            "_airplay._tcp.local",
            "Living Room._airplay._tcp.local",
            120,
        );
        append_srv_rr(
            &mut query_with_ka,
            "Living Room._airplay._tcp.local",
            7000,
            "Living-Room.local",
            120,
        );
        append_txt_rr(
            &mut query_with_ka,
            "Living Room._airplay._tcp.local",
            &[
                "deviceid=02:AA:BB:CC:DD:01",
                "features=0x4A7FDFD5,0x3C177FDE",
                "model=AppleTV11,1",
            ],
            120,
        );
        append_a_rr(
            &mut query_with_ka,
            "Living-Room.local",
            Ipv4Addr::new(192, 0, 2, 50),
            120,
        );

        let querier_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        let parsed =
            parse_mdns_response_packet(&query_with_ka, querier_ip).expect("query ignored cleanly");
        assert!(
            parsed.is_empty(),
            "QR==0 query with Known-Answers must never produce devices"
        );

        let mut cache = MdnsRecordCache::new();
        let ingested = cache
            .ingest_packet(&query_with_ka, querier_ip)
            .expect("ingest query ok");
        assert!(!ingested, "QR==0 packet must return ingested=false");
        assert!(cache.materialize_devices().is_empty());
    }

    #[test]
    fn test_mdns_ignores_ttl_zero_goodbye_records() {
        let sender_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));

        // Pure RFC 6762 §10.1 goodbye packet (QR = 1, all TTL = 0).
        let mut goodbye = build_dns_header(0x8400, 0, 4, 0, 0);
        append_ptr_rr(
            &mut goodbye,
            "_airplay._tcp.local",
            "Departing TV._airplay._tcp.local",
            0,
        );
        append_srv_rr(
            &mut goodbye,
            "Departing TV._airplay._tcp.local",
            7000,
            "Departing-TV.local",
            0,
        );
        append_txt_rr(
            &mut goodbye,
            "Departing TV._airplay._tcp.local",
            &[
                "deviceid=AA:BB:CC:DD:EE:01",
                "features=0x4A7FDFD5,0x3C177FDE",
                "model=AppleTV11,1",
            ],
            0,
        );
        append_a_rr(
            &mut goodbye,
            "Departing-TV.local",
            Ipv4Addr::new(192, 0, 2, 50),
            0,
        );

        let devices =
            parse_mdns_response_packet(&goodbye, sender_ip).expect("goodbye parsed cleanly");
        assert!(devices.is_empty(), "TTL==0 goodbye records must be ignored");

        // Mixed packet: one live receiver (TTL=120) and one goodbye receiver (TTL=0).
        let mut mixed = build_dns_header(0x8400, 0, 6, 0, 0);
        append_ptr_rr(
            &mut mixed,
            "_airplay._tcp.local",
            "Living Room._airplay._tcp.local",
            120,
        );
        append_srv_rr(
            &mut mixed,
            "Living Room._airplay._tcp.local",
            7000,
            "Living-Room.local",
            120,
        );
        append_txt_rr(
            &mut mixed,
            "Living Room._airplay._tcp.local",
            &[
                "deviceid=02:AA:BB:CC:DD:01",
                "features=0x4A7FDFD5,0x3C177FDE",
                "model=AppleTV11,1",
            ],
            120,
        );
        append_a_rr(
            &mut mixed,
            "Living-Room.local",
            Ipv4Addr::new(192, 0, 2, 50),
            120,
        );
        append_ptr_rr(
            &mut mixed,
            "_airplay._tcp.local",
            "Departing TV._airplay._tcp.local",
            0,
        );
        // TTL == 0 A record for Living-Room.local must NOT overwrite the valid TTL=120 A record.
        append_a_rr(
            &mut mixed,
            "Living-Room.local",
            Ipv4Addr::new(192, 0, 2, 250),
            0,
        );

        let mixed_devices =
            parse_mdns_response_packet(&mixed, sender_ip).expect("mixed parsed cleanly");
        assert_eq!(mixed_devices.len(), 1);
        assert_eq!(mixed_devices[0].id, "02:AA:BB:CC:DD:01");
        assert_eq!(
            mixed_devices[0].ip,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50))
        );
    }

    #[test]
    fn test_mdns_cache_assembles_split_apple_tv_packets_mixed_case_and_no_cross_host_a_leak() {
        let mut cache = MdnsRecordCache::new();
        let unrelated_sender = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
        let loopback_fallback = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Packet 1: Unrelated LAN host advertises a printer + its own A record.
        let mut pkt_unrelated = build_dns_header(0x8400, 0, 2, 0, 0);
        append_ptr_rr(
            &mut pkt_unrelated,
            "_printer._tcp.local",
            "Office Printer._printer._tcp.local",
            120,
        );
        append_a_rr(
            &mut pkt_unrelated,
            "Office-Printer.local",
            Ipv4Addr::new(192, 0, 2, 99),
            120,
        );
        assert!(cache
            .ingest_packet(&pkt_unrelated, unrelated_sender)
            .expect("ingest unrelated"));

        // Packet 2: Split Apple TV multicast response #1 (PTR only, mixed-case service labels).
        let mut pkt_ptr = build_dns_header(0x8400, 0, 1, 0, 0);
        append_ptr_rr(
            &mut pkt_ptr,
            "_AirPlay._TCP.local",
            "Living Room._AirPlay._TCP.local",
            120,
        );
        assert!(cache
            .ingest_packet(&pkt_ptr, loopback_fallback)
            .expect("ingest split ptr"));

        // Even before SRV/A arrives, the unrelated printer's A record (192.0.2.99) MUST NOT leak!
        let mid_devices = cache.materialize_devices();
        assert_eq!(mid_devices.len(), 1);
        assert_ne!(
            mid_devices[0].ip,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
            "unrelated host A record must never leak onto another instance"
        );
        assert_eq!(mid_devices[0].ip, loopback_fallback);

        // Packet 3: Split Apple TV response #2 (SRV with uppercase host + TXT with lowercase deviceid).
        let mut pkt_srv_txt = build_dns_header(0x8400, 0, 2, 0, 0);
        append_srv_rr(
            &mut pkt_srv_txt,
            "living room._airplay._tcp.local",
            7000,
            "LIVING-ROOM.LOCAL",
            120,
        );
        append_txt_rr(
            &mut pkt_srv_txt,
            "LIVING ROOM._AIRPLAY._TCP.LOCAL",
            &[
                "deviceid=02:aa:bb:cc:dd:01",
                "features=0x4A7FDFD5,0x3C177FDE",
                "flags=0x644",
                "model=AppleTV11,1",
                "srcvers=1005.13.2",
            ],
            120,
        );
        assert!(cache
            .ingest_packet(&pkt_srv_txt, loopback_fallback)
            .expect("ingest split srv+txt"));

        // Packet 4: Split Apple TV response #3 (lowercased A record + AAAA + _raop._tcp TXT).
        let mut pkt_a_raop = build_dns_header(0x8400, 0, 5, 0, 0);
        append_a_rr(
            &mut pkt_a_raop,
            "living-room.local",
            Ipv4Addr::new(192, 0, 2, 50),
            120,
        );
        append_aaaa_rr(
            &mut pkt_a_raop,
            "Living-Room.local",
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0x02aa, 0xbbff, 0xfecc, 0xdd01),
            120,
        );
        append_ptr_rr(
            &mut pkt_a_raop,
            "_raop._tcp.local",
            "02aabbccdd01@Living Room._raop._tcp.local",
            120,
        );
        append_srv_rr(
            &mut pkt_a_raop,
            "02aabbccdd01@Living Room._raop._tcp.local",
            7000,
            "Living-Room.local",
            120,
        );
        append_txt_rr(
            &mut pkt_a_raop,
            "02aabbccdd01@Living Room._raop._tcp.local",
            &[
                "am=AppleTV11,1",
                "pi=22222222-3333-4444-8555-666666666666",
                "vs=1005.13.2",
            ],
            120,
        );
        assert!(cache
            .ingest_packet(&pkt_a_raop, loopback_fallback)
            .expect("ingest split a+raop"));

        let devices = cache.materialize_devices();
        assert_eq!(devices.len(), 1);
        let tv = &devices[0];
        assert_eq!(tv.id, "02:AA:BB:CC:DD:01");
        assert_eq!(tv.name, "Living Room");
        assert_eq!(tv.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(tv.port, 7000);
        assert_eq!(tv.model, "AppleTV11,1");
        assert!(tv.can_screen_mirror());
        assert!(tv.is_supported_screen_receiver());
        assert_eq!(
            tv.pairing_id.as_deref(),
            Some("22222222-3333-4444-8555-666666666666")
        );
        assert_eq!(tv.source_version.as_deref(), Some("1005.13.2"));
    }

    #[test]
    fn test_mdns_cache_merges_ptr_only_airplay_with_mac_raop_and_ipv6_fallback() {
        let mut cache = MdnsRecordCache::new();
        let fallback_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Packet 1: PTR-only `_airplay._tcp` (no TXT -> placeholder ID "Living Room").
        let mut pkt_airplay_ptr = build_dns_header(0x8400, 0, 1, 0, 0);
        append_ptr_rr(
            &mut pkt_airplay_ptr,
            "_airplay._tcp.local",
            "Living Room._airplay._tcp.local",
            120,
        );
        cache
            .ingest_packet(&pkt_airplay_ptr, fallback_ip)
            .expect("ingest airplay ptr");

        // Packet 2: `_raop._tcp` with MAC prefix + SRV + TXT + A record for the same receiver.
        let mut pkt_raop = build_dns_header(0x8400, 0, 4, 0, 0);
        append_ptr_rr(
            &mut pkt_raop,
            "_raop._tcp.local",
            "02AABBCCDD01@Living Room._raop._tcp.local",
            120,
        );
        append_srv_rr(
            &mut pkt_raop,
            "02AABBCCDD01@Living Room._raop._tcp.local",
            7000,
            "Living-Room.local",
            120,
        );
        append_txt_rr(
            &mut pkt_raop,
            "02AABBCCDD01@Living Room._raop._tcp.local",
            &["am=AppleTV11,1", "ft=0x4A7FDFD5,0x3C177FDE"],
            120,
        );
        append_a_rr(
            &mut pkt_raop,
            "living-room.local",
            Ipv4Addr::new(192, 0, 2, 50),
            120,
        );
        cache
            .ingest_packet(&pkt_raop, fallback_ip)
            .expect("ingest raop");

        let devices = cache.materialize_devices();
        assert_eq!(
            devices.len(),
            1,
            "PTR-only placeholder ID must merge with MAC-identified RAOP record"
        );
        assert_eq!(devices[0].id, "02:AA:BB:CC:DD:01");
        assert_eq!(devices[0].name, "Living Room");
        assert_eq!(devices[0].host_name, "Living-Room.local");
        assert_eq!(devices[0].ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(devices[0].model, "AppleTV11,1");
        assert!(devices[0].is_supported_screen_receiver());

        // IPv6-only receiver prefers ULA over link-local AAAA when no A record exists.
        let mut v6_cache = MdnsRecordCache::new();
        let mut pkt_v6 = build_dns_header(0x8400, 0, 5, 0, 0);
        append_ptr_rr(
            &mut pkt_v6,
            "_airplay._tcp.local",
            "Studio._airplay._tcp.local",
            120,
        );
        append_srv_rr(
            &mut pkt_v6,
            "Studio._airplay._tcp.local",
            7000,
            "Studio.local",
            120,
        );
        append_txt_rr(
            &mut pkt_v6,
            "Studio._airplay._tcp.local",
            &[
                "deviceid=aa:bb:cc:dd:ee:ff",
                "features=0x4A7FDFD5,0x3C177FDE",
                "model=AppleTV14,1",
            ],
            120,
        );
        let ll_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4);
        let ula_v6 = Ipv6Addr::new(0xfd00, 0x1234, 0x5678, 0x0001, 0, 0, 0, 0x50);
        append_aaaa_rr(&mut pkt_v6, "studio.local", ll_v6, 120);
        append_aaaa_rr(&mut pkt_v6, "STUDIO.LOCAL", ula_v6, 120);
        v6_cache
            .ingest_packet(&pkt_v6, fallback_ip)
            .expect("ingest v6");
        let v6_devs = v6_cache.materialize_devices();
        assert_eq!(v6_devs.len(), 1);
        assert_eq!(v6_devs[0].id, "AA:BB:CC:DD:EE:FF");
        assert_eq!(v6_devs[0].ip, IpAddr::V6(ula_v6));
    }

    #[test]
    fn test_merge_from_updates_authoritative_fields_and_normalizes_deviceid_uppercase() {
        // 1. Lowercase `deviceid` in TXT is normalized to uppercase in `from_txt`.
        let auth_dev = DiscoveredDevice::from_txt(
            "Living Room TV",
            Some("AppleTV-LivingRoom.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            7001,
            &[
                "deviceid=02:aa:bb:cc:dd:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
                "srcvers=1005.13.2".to_string(),
            ],
        );
        assert_eq!(auth_dev.id, "02:AA:BB:CC:DD:01");

        // 2. Merging an authoritative record into a PTR-only placeholder upgrades id/ip/port/name/host_name.
        let mut ptr_stub = DiscoveredDevice::from_txt(
            "Living Room",
            None,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            &[],
        );
        assert_eq!(ptr_stub.id, "Living Room");
        assert_eq!(ptr_stub.ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(ptr_stub.port, DEFAULT_AIRPLAY_PORT);

        ptr_stub.merge_from(&auth_dev);
        assert_eq!(ptr_stub.id, "02:AA:BB:CC:DD:01");
        assert_eq!(ptr_stub.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(ptr_stub.port, 7001);
        assert_eq!(ptr_stub.name, "Living Room TV");
        assert_eq!(ptr_stub.host_name, "AppleTV-LivingRoom.local");
        assert_eq!(ptr_stub.model, "AppleTV11,1");

        // 3. Merging a newer authoritative mDNS record updates IP/port/name/host_name cleanly.
        let refreshed_auth = DiscoveredDevice::from_txt(
            "Family Room",
            Some("Family-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            7100,
            &[
                "deviceid=02:AA:BB:CC:DD:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        ptr_stub.merge_from(&refreshed_auth);
        assert_eq!(ptr_stub.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)));
        assert_eq!(ptr_stub.port, 7100);
        assert_eq!(ptr_stub.name, "Family Room");
        assert_eq!(ptr_stub.host_name, "Family-Room.local");

        // 4. Merging a non-authoritative PTR stub or lower-quality IP must NOT clobber authoritative fields.
        let stale_stub = DiscoveredDevice::from_txt(
            "Stale Stub",
            Some("Stale-Stub.local."),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            5000,
            &[],
        );
        ptr_stub.merge_from(&stale_stub);
        assert_eq!(ptr_stub.id, "02:AA:BB:CC:DD:01");
        assert_eq!(ptr_stub.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)));
        assert_eq!(ptr_stub.port, 7100);
        assert_eq!(ptr_stub.name, "Family Room");
        assert_eq!(ptr_stub.host_name, "Family-Room.local");
    }

    #[test]
    fn test_discover_mdns_on_target_loopback_split_packets_sync() {
        let responder = UdpSocket::bind("127.0.0.1:0").expect("bind mock responder");
        responder
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");
        let target_addr = responder.local_addr().expect("local addr");

        let server = std::thread::spawn(move || {
            let mut rx = [0u8; 512];
            let (n, peer) = responder.recv_from(&mut rx).expect("recv query");
            // Verify client sent a 2-question QM query (QU=0).
            assert_eq!(u16::from_be_bytes([rx[2], rx[3]]), 0);
            assert_eq!(u16::from_be_bytes([rx[4], rx[5]]), 2);
            let (_, next1) = decode_dns_name(&rx[..n], 12).expect("q1");
            assert_eq!(u16::from_be_bytes([rx[next1 + 2], rx[next1 + 3]]), 0x0001);

            // 1. Send a QR==0 Known-Answer query (must be ignored).
            let mut ka_query = build_dns_header(0x0000, 1, 1, 0, 0);
            append_dns_question(&mut ka_query, "_airplay._tcp.local", 12, 0x0001);
            append_ptr_rr(
                &mut ka_query,
                "_airplay._tcp.local",
                "Ghost._airplay._tcp.local",
                120,
            );
            responder.send_to(&ka_query, peer).expect("send ka query");

            // 2. Send a TTL==0 goodbye response (must be ignored).
            let mut goodbye = build_dns_header(0x8400, 0, 1, 0, 0);
            append_ptr_rr(
                &mut goodbye,
                "_airplay._tcp.local",
                "Departed._airplay._tcp.local",
                0,
            );
            responder.send_to(&goodbye, peer).expect("send goodbye");

            // 3. Send split packet A (PTR + SRV + TXT, mixed case).
            let mut pkt_a = build_dns_header(0x8400, 0, 3, 0, 0);
            append_ptr_rr(
                &mut pkt_a,
                "_airplay._tcp.local",
                "Living Room._airplay._tcp.local",
                120,
            );
            append_srv_rr(
                &mut pkt_a,
                "LIVING ROOM._AIRPLAY._TCP.LOCAL",
                7000,
                "Living-Room.local",
                120,
            );
            append_txt_rr(
                &mut pkt_a,
                "living room._airplay._tcp.local",
                &[
                    "deviceid=02:aa:bb:cc:dd:01",
                    "features=0x4A7FDFD5,0x3C177FDE",
                    "model=AppleTV11,1",
                ],
                120,
            );
            responder.send_to(&pkt_a, peer).expect("send pkt A");

            // 4. Send split packet B (A record for living-room.local + unrelated host A).
            let mut pkt_b = build_dns_header(0x8400, 0, 2, 0, 0);
            append_a_rr(
                &mut pkt_b,
                "unrelated.local",
                Ipv4Addr::new(192, 0, 2, 99),
                120,
            );
            append_a_rr(
                &mut pkt_b,
                "living-room.local",
                Ipv4Addr::new(192, 0, 2, 50),
                120,
            );
            responder.send_to(&pkt_b, peer).expect("send pkt B");
        });

        let devices = discover_mdns_on_target(target_addr, Duration::from_millis(250))
            .expect("sync loopback discover");
        server.join().expect("join mock responder");

        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, "02:AA:BB:CC:DD:01");
        assert_eq!(devices[0].name, "Living Room");
        assert_eq!(devices[0].ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(devices[0].port, 7000);
        assert_eq!(devices[0].model, "AppleTV11,1");
        assert!(devices[0].is_supported_screen_receiver());
    }

    #[test]
    fn test_multicast_target_detection_and_interface_enumeration() {
        assert!(is_mdns_multicast_target(SocketAddr::new(
            IpAddr::V4(MDNS_MULTICAST_V4),
            MDNS_PORT
        )));
        assert!(!is_mdns_multicast_target(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            5353
        )));
        assert!(!is_mdns_multicast_target(SocketAddr::new(
            IpAddr::V4(MDNS_MULTICAST_V4),
            5354
        )));

        let ifaces = enumerate_multicast_ipv4_interfaces();
        assert!(
            !ifaces.is_empty(),
            "interface enumeration must always yield at least UNSPECIFIED fallback"
        );
        for ip in &ifaces {
            assert!(!ip.is_loopback(), "loopback interfaces must be excluded");
        }
    }

    #[test]
    fn test_receiver_kind_classification_homepod_audio_only_and_dedup() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 70));

        // 1. HomePod mini advertising both _airplay._tcp (port 7000) and _raop._tcp (port 5000)
        //    with AUDIO + ALAC + CoreUtils pairing and NO SCREEN_MIRRORING bit 7.
        let mut cache = MdnsRecordCache::new();
        let mut pkt = build_dns_header(0x8400, 0, 7, 0, 0);
        append_ptr_rr(
            &mut pkt,
            "_airplay._tcp.local",
            "Kitchen HomePod._airplay._tcp.local",
            120,
        );
        append_srv_rr(
            &mut pkt,
            "Kitchen HomePod._airplay._tcp.local",
            7000,
            "Kitchen-HomePod.local",
            120,
        );
        append_txt_rr(
            &mut pkt,
            "Kitchen HomePod._airplay._tcp.local",
            &[
                "deviceid=aa-bb-cc-dd-ee-11",
                "features=0x445F8A00,0x1C340",
                "flags=0x4",
                "model=AudioAccessory5,1",
                "srcvers=366.0",
            ],
            120,
        );
        append_ptr_rr(
            &mut pkt,
            "_raop._tcp.local",
            "AABBCCDDEE11@Kitchen HomePod._raop._tcp.local",
            120,
        );
        append_srv_rr(
            &mut pkt,
            "AABBCCDDEE11@Kitchen HomePod._raop._tcp.local",
            5000,
            "Kitchen-HomePod.local",
            120,
        );
        append_txt_rr(
            &mut pkt,
            "AABBCCDDEE11@Kitchen HomePod._raop._tcp.local",
            &[
                "am=AudioAccessory5,1",
                "cn=0,1,2,3",
                "ch=2",
                "sr=44100",
                "ss=16",
                "ft=0x445F8A00,0x1C340",
            ],
            120,
        );
        append_a_rr(
            &mut pkt,
            "Kitchen-HomePod.local",
            Ipv4Addr::new(192, 0, 2, 70),
            120,
        );
        cache.ingest_packet(&pkt, ip).expect("ingest homepod");

        let mut devices = cache.materialize_devices();
        assert_eq!(
            devices.len(),
            1,
            "HomePod _airplay + _raop must deduplicate"
        );
        let hp = &devices[0];
        assert_eq!(hp.id, "AA:BB:CC:DD:EE:11");
        assert_eq!(hp.name, "Kitchen HomePod");
        assert_eq!(
            hp.port, 7000,
            "AirPlay 2 port 7000 must not be downgraded to RAOP 5000"
        );
        assert_eq!(hp.receiver_kind(), ReceiverKind::AudioOnly);
        assert!(hp.is_audio_only());
        assert!(!hp.supports_video_mirroring());
        assert!(!hp.is_supported_screen_receiver());
        assert!(hp.supports_audio_streaming());
        assert!(hp.is_supported_audio_receiver());
        assert!(hp.is_supported_receiver());

        // Merge order reversal: merging RAOP port 5000 into AirPlay port 7000 preserves 7000
        let raop_only = DiscoveredDevice::from_txt(
            "AABBCCDDEE11@Kitchen HomePod",
            Some("Kitchen-HomePod.local."),
            ip,
            5000,
            &["am=AudioAccessory5,1".to_string(), "cn=0,1".to_string()],
        );
        assert!(raop_only.is_audio_only());
        assert!(raop_only.features.supports_audio());
        assert!(raop_only.features.supports_alac());

        let mut airplay_first = hp.clone();
        airplay_first.merge_from(&raop_only);
        assert_eq!(airplay_first.port, 7000);
        assert_eq!(airplay_first.receiver_kind(), ReceiverKind::AudioOnly);

        // retain_supported_receivers keeps DisplayAndAudio + AudioOnly and drops macOS + stubs
        let tv = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            7000,
            &[
                "deviceid=02:AA:BB:CC:DD:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        let mac = DiscoveredDevice::from_txt(
            "Work MacBook",
            Some("Work-MacBook.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62)),
            7000,
            &[
                "deviceid=02:AA:BB:CC:DD:02".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=Mac15,12".to_string(),
            ],
        );
        let bare_stub = DiscoveredDevice::from_txt(
            "Incomplete",
            None,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
            7000,
            &[],
        );
        assert_eq!(tv.receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert_eq!(mac.receiver_kind(), ReceiverKind::Unsupported);
        assert_eq!(bare_stub.receiver_kind(), ReceiverKind::Unsupported);

        devices.push(tv);
        devices.push(mac);
        devices.push(bare_stub);
        retain_supported_receivers(&mut devices);
        assert_eq!(devices.len(), 2);
        assert!(devices
            .iter()
            .any(|d| d.receiver_kind() == ReceiverKind::AudioOnly));
        assert!(devices
            .iter()
            .any(|d| d.receiver_kind() == ReceiverKind::DisplayAndAudio));
    }

    #[test]
    fn test_third_party_tv_quirky_features_and_get_info_bplist_hardening() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 81));

        // Split features with trailing comma, padded low word, and NTP-only high word
        let roku_trailing = AirPlayFeatures::parse("0x5A7FFFF7,").expect("trailing comma");
        assert_eq!(roku_trailing.bits(), 0x5A7F_FFF7);
        assert!(roku_trailing.supports_screen_mirroring());
        assert!(!roku_trailing.supports_ptp());

        let padded = AirPlayFeatures::parse("0x000000004A7FDFD5, 0x000000000001C140")
            .expect("zero-padded split");
        assert_eq!(padded.bits(), 0x0001_C140_4A7F_DFD5);
        assert!(padded.supports_screen_mirroring());
        assert!(padded.supports_coreutils_pairing());
        assert!(padded.supports_transient_pairing());
        assert!(!padded.supports_ptp());

        assert!(AirPlayFeatures::parse(",").is_err());
        assert!(AirPlayFeatures::parse("0x").is_err());

        // 64-bit status flags string truncates gracefully to low 32 bits
        let sf = AirPlayStatusFlags::parse("0x100000208").expect("parse wide flags");
        assert!(sf.requires_pairing());

        // Quirky Samsung/LG/Roku GET /info bplist: macAddress, friendlyName, manufacturer,
        // signed negative Int features, Real refreshRate, widthPixels/heightPixels, publicKey hex
        let mut root = BTreeMap::new();
        root.insert(
            "macAddress".to_string(),
            BplistValue::String("aabbcc112233".to_string()),
        );
        root.insert(
            "friendlyName".to_string(),
            BplistValue::String("Samsung Q90 TV".to_string()),
        );
        root.insert(
            "manufacturer".to_string(),
            BplistValue::String("Samsung".to_string()),
        );
        root.insert(
            "features".to_string(),
            BplistValue::Int(0x0001_C140_4A7F_DFD5_u64 as i64),
        );
        root.insert("sf".to_string(), BplistValue::String("0x44".to_string()));
        root.insert(
            "publicKey".to_string(),
            BplistValue::String("aa".repeat(32)),
        );
        root.insert(
            "displays".to_string(),
            BplistValue::Array(vec![BplistValue::Dict(BTreeMap::from([
                ("widthPixels".to_string(), BplistValue::UInt(3840)),
                ("heightPixels".to_string(), BplistValue::UInt(2160)),
                ("maxFPS".to_string(), BplistValue::Real(59.94)),
            ]))]),
        );

        let dev = parse_get_info_response(&encode_bplist(&BplistValue::Dict(root)), ip, 7000)
            .expect("parse quirky TV /info");
        assert_eq!(dev.id, "AA:BB:CC:11:22:33");
        assert_eq!(dev.name, "Samsung Q90 TV");
        assert_eq!(dev.model, "Samsung");
        assert_eq!(dev.receiver_kind(), ReceiverKind::DisplayAndAudio);
        assert!(dev.supports_video_mirroring());
        assert!(!dev.features.supports_ptp());
        assert_eq!(dev.max_display_mode, Some((3840, 2160, 60)));
        assert_eq!(
            dev.public_key_hex.as_deref(),
            Some("aa".repeat(32).as_str())
        );
    }

    #[test]
    fn test_probe_direct_ip_non_200_without_content_length_returns_immediately_on_persistent_rtsp()
    {
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::mpsc;
        use std::time::Instant;

        for (status, reason, expected_substr) in [
            (401u16, "Unauthorized", "access denied"),
            (403, "Forbidden", "access denied"),
            (470, "Connection Authorization Required", "access denied"),
            (404, "Not Found", "404 Not Found"),
            (503, "Service Unavailable", "server error 503"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rtsp");
            let addr = listener.local_addr().expect("local addr");
            let (release_tx, release_rx) = mpsc::channel::<()>();

            let srv = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req).expect("read GET /info");
                // Persistent RTSP reply: intentionally omits Content-Length and keeps TCP open.
                let reply = format!("RTSP/1.0 {status} {reason}\r\nCSeq: 1\r\n\r\n");
                stream.write_all(reply.as_bytes()).expect("write status");
                stream.flush().expect("flush");
                let _ = release_rx.recv_timeout(Duration::from_secs(3));
            });

            let started = Instant::now();
            let err = probe_direct_ip(&addr.to_string(), Duration::from_secs(2))
                .expect_err("non-200 GET /info must error");
            let elapsed = started.elapsed();

            let _ = release_tx.send(());
            srv.join().expect("join mock rtsp");

            assert!(
                elapsed < Duration::from_millis(500),
                "non-200 ({status}) without Content-Length hung for {elapsed:?} on persistent RTSP"
            );
            match err {
                CoreError::ProtocolParse(msg) => {
                    assert_eq!(msg, describe_get_info_status(status));
                    assert!(
                        msg.contains(expected_substr),
                        "status {status} error '{msg}' missing '{expected_substr}'"
                    );
                }
                other => {
                    panic!("expected actionable ProtocolParse for status {status}, got {other:?}")
                }
            }
        }
    }

    #[test]
    fn test_decode_dns_name_rejects_compression_bomb_oversized_wire_name_and_reserved_labels() {
        // 1. Exact RFC 1035 max wire name (64 + 64 + 64 + 62 + 1 = 255 wire bytes) succeeds.
        let max_valid_name = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        let mut valid_wire = Vec::new();
        try_encode_dns_name(&mut valid_wire, &max_valid_name).expect("255-byte wire name valid");
        assert_eq!(valid_wire.len(), 255);
        let (decoded, next) = decode_dns_name(&valid_wire, 0).expect("decode 255-byte wire name");
        assert_eq!(decoded, max_valid_name);
        assert_eq!(next, 255);

        // 2. Uncompressed 256-byte wire name (64 + 64 + 64 + 63 + 1 = 256) must be rejected.
        let mut too_long = Vec::new();
        for ch in *b"abc" {
            too_long.push(63);
            too_long.extend(std::iter::repeat_n(ch, 63));
        }
        too_long.push(62);
        too_long.extend(std::iter::repeat_n(b'd', 62));
        too_long.push(0);
        assert_eq!(too_long.len(), 256);
        assert!(
            matches!(
                decode_dns_name(&too_long, 0),
                Err(CoreError::ProtocolParse(msg)) if msg.contains("255-byte")
            ),
            "256-byte wire DNS name must be rejected"
        );

        // 3. Multi-hop DNS compression expansion bomb (chain of pointers each prepending
        //    three 63-byte labels -> would expand far past 255 bytes within 16 jumps).
        let mut bomb_pkt = vec![0u8; 12]; // dummy DNS header
        let mut prev_offset: Option<u16> = None;
        for level in 0..8u8 {
            let cur_offset = bomb_pkt.len() as u16;
            for sub in 0..3u8 {
                bomb_pkt.push(63);
                bomb_pkt.extend(std::iter::repeat_n(b'a' + level + sub, 63));
            }
            if let Some(prev) = prev_offset {
                let ptr = 0xC000u16 | prev;
                bomb_pkt.extend_from_slice(&ptr.to_be_bytes());
            } else {
                bomb_pkt.push(0);
            }
            prev_offset = Some(cur_offset);
        }
        let start = prev_offset.expect("chain root") as usize;
        assert!(
            matches!(
                decode_dns_name(&bomb_pkt, start),
                Err(CoreError::ProtocolParse(msg)) if msg.contains("255-byte")
            ),
            "DNS compression expansion bomb must be rejected at 255-byte wire cap"
        );

        // 4. Reserved label types 0x40 and 0x80 must be rejected (never treated as literal lengths).
        for reserved_byte in [0x40u8, 0x41, 0x7F, 0x80, 0x85, 0xBF] {
            let mut pkt = vec![reserved_byte];
            pkt.extend(std::iter::repeat_n(b'x', 64));
            pkt.push(0);
            assert!(
                matches!(
                    decode_dns_name(&pkt, 0),
                    Err(CoreError::ProtocolParse(msg)) if msg.contains("reserved DNS label type")
                ),
                "reserved label byte 0x{reserved_byte:02x} must be rejected"
            );
        }
    }

    #[test]
    fn test_encode_dns_name_rejects_labels_over_63_bytes_and_oversized_names() {
        // 63-byte label succeeds.
        let ok_label = format!("{}.local", "a".repeat(63));
        let mut ok_buf = Vec::new();
        try_encode_dns_name(&mut ok_buf, &ok_label).expect("63-byte label valid");
        let (roundtrip, _) = decode_dns_name(&ok_buf, 0).expect("decode valid");
        assert_eq!(roundtrip, ok_label);

        // 64-byte label (would have truncated to 0x40 reserved label type) and 300-byte label
        // (would have wrapped to 44 via `as u8`) must both be rejected without mutating `buf`.
        for bad_len in [64usize, 192, 300] {
            let bad_name = format!("{}.local", "z".repeat(bad_len));
            let mut buf = vec![0xAA, 0xBB];
            let err = try_encode_dns_name(&mut buf, &bad_name)
                .expect_err("label > 63 bytes must be rejected");
            assert!(matches!(err, CoreError::InvalidArgument(_)));
            assert_eq!(buf, vec![0xAA, 0xBB], "buffer must remain untouched on err");

            let panicked = std::panic::catch_unwind(|| {
                let mut tmp = Vec::new();
                encode_dns_name(&mut tmp, &bad_name);
            });
            assert!(
                panicked.is_err(),
                "encode_dns_name must reject {bad_len}-byte label instead of truncating"
            );
        }

        // Valid individual labels whose total wire length is 256 bytes (> 255) must be rejected.
        let too_long_name = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        let mut buf = Vec::new();
        assert!(matches!(
            try_encode_dns_name(&mut buf, &too_long_name),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(buf.is_empty());
    }

    #[test]
    fn test_mdns_cache_bounds_flood_instances_hosts_txt_and_rrs_per_packet() {
        use std::time::{Duration, Instant};

        let mut cache = MdnsRecordCache::new();
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200));

        // 1. Single packet packing 200 PTR RRs must be capped at MAX_MDNS_RECORDS_PER_PACKET (128).
        let mut mega_pkt = build_dns_header(0x8400, 0, 200, 0, 0);
        for i in 0..200u16 {
            append_ptr_rr(
                &mut mega_pkt,
                "_airplay._tcp.local",
                &format!("FloodSingle{i}._airplay._tcp.local"),
                120,
            );
        }
        assert!(cache.ingest_packet(&mega_pkt, attacker_ip).expect("ingest"));
        assert_eq!(
            cache.instances.len(),
            MAX_MDNS_RECORDS_PER_PACKET,
            "single packet must process at most {MAX_MDNS_RECORDS_PER_PACKET} RRs"
        );

        // 2. Flood 600 distinct PTR + SRV + TXT + A + AAAA records across packets.
        for i in 0..600u16 {
            let inst = format!("FloodHost{i}._airplay._tcp.local");
            let host = format!("flood-host-{i}.local");
            let mut pkt = build_dns_header(0x8400, 0, 5, 0, 0);
            append_ptr_rr(&mut pkt, "_airplay._tcp.local", &inst, 120);
            append_srv_rr(&mut pkt, &inst, 7000, &host, 120);
            append_txt_rr(
                &mut pkt,
                &inst,
                &[
                    &format!("deviceid=02:00:00:00:{:02X}:{:02X}", i >> 8, i & 0xFF),
                    "features=0x4A7FDFD5,0x3C177FDE",
                    "model=AppleTV11,1",
                ],
                120,
            );
            append_a_rr(
                &mut pkt,
                &host,
                Ipv4Addr::new(192, 0, (i >> 8) as u8, (i & 0xFF) as u8),
                120,
            );
            append_aaaa_rr(
                &mut pkt,
                &host,
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, i + 1),
                120,
            );
            cache
                .ingest_packet(&pkt, attacker_ip)
                .expect("ingest flood pkt");
        }

        assert!(cache.instances.len() <= MAX_MDNS_CACHED_INSTANCES);
        assert!(cache.srv_records.len() <= MAX_MDNS_CACHED_INSTANCES);
        assert!(cache.txt_records.len() <= MAX_MDNS_CACHED_INSTANCES);
        assert!(cache.a_records.len() <= MAX_MDNS_CACHED_HOSTS);
        assert!(cache.aaaa_records.len() <= MAX_MDNS_CACHED_HOSTS);

        let started = Instant::now();
        let devices = cache.materialize_devices();
        let elapsed = started.elapsed();
        assert!(devices.len() <= MAX_MDNS_CACHED_INSTANCES);
        assert!(
            elapsed < Duration::from_millis(250),
            "bounded materialize_devices took too long: {elapsed:?}"
        );

        // 3. TXT entry count (<= 64) and total TXT bytes (<= 4 KiB) per instance are strictly bounded.
        let mut txt_cache = MdnsRecordCache::new();
        let mut huge_txt_pkt = build_dns_header(0x8400, 0, 1, 0, 0);
        let entries_100: Vec<String> = (0..100).map(|i| format!("k{i:03}=value")).collect();
        let refs_100: Vec<&str> = entries_100.iter().map(String::as_str).collect();
        append_txt_rr(
            &mut huge_txt_pkt,
            "TxtCount._airplay._tcp.local",
            &refs_100,
            120,
        );
        txt_cache
            .ingest_packet(&huge_txt_pkt, attacker_ip)
            .expect("ingest huge txt count");
        let stored_count = txt_cache
            .txt_records
            .get("txtcount._airplay._tcp.local")
            .expect("stored txt");
        assert!(
            stored_count.len() <= MAX_MDNS_TXT_ENTRIES_PER_INSTANCE,
            "TXT entry count {} exceeded cap {}",
            stored_count.len(),
            MAX_MDNS_TXT_ENTRIES_PER_INSTANCE
        );

        let mut huge_bytes_pkt = build_dns_header(0x8400, 0, 1, 0, 0);
        let big_entries: Vec<String> = (0..40)
            .map(|i| format!("b{i:02}={}", "x".repeat(200)))
            .collect();
        let big_refs: Vec<&str> = big_entries.iter().map(String::as_str).collect();
        append_txt_rr(
            &mut huge_bytes_pkt,
            "TxtBytes._airplay._tcp.local",
            &big_refs,
            120,
        );
        txt_cache
            .ingest_packet(&huge_bytes_pkt, attacker_ip)
            .expect("ingest huge txt bytes");
        let stored_bytes = txt_cache
            .txt_records
            .get("txtbytes._airplay._tcp.local")
            .expect("stored txt bytes");
        let total_txt_bytes: usize = stored_bytes.iter().map(String::len).sum();
        assert!(
            total_txt_bytes <= MAX_MDNS_TXT_BYTES_PER_INSTANCE,
            "TXT total bytes {total_txt_bytes} exceeded cap {MAX_MDNS_TXT_BYTES_PER_INSTANCE}"
        );
    }

    #[test]
    fn test_probe_direct_ip_enforces_total_deadline_against_slowloris_trickle() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::sync::mpsc;

        // 1. Slowloris header trickle: 1 byte every 35 ms must fail within total 200 ms deadline
        //    rather than resetting the per-read timeout indefinitely.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind slowloris header server");
        let addr = listener.local_addr().expect("local addr");
        let (stop_tx, stop_rx) = mpsc::channel::<()>();

        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req);
            let trickle = b"RTSP/1.0 200 OK\r\nX-Slow: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
            for &b in trickle {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                if stream.write_all(&[b]).is_err() {
                    break;
                }
                let _ = stream.flush();
                std::thread::sleep(Duration::from_millis(35));
            }
        });

        let started = Instant::now();
        let err = probe_direct_ip(&addr.to_string(), Duration::from_millis(200))
            .expect_err("slowloris header trickle must time out");
        let elapsed = started.elapsed();
        let _ = stop_tx.send(());
        srv.join().expect("join header trickle server");

        assert!(
            elapsed < Duration::from_millis(700),
            "slowloris header trickle exceeded total deadline bound: {elapsed:?} (err={err:?})"
        );

        // 2. Slowloris body trickle advertising 4 MiB Content-Length: must time out cleanly
        //    within the total deadline without pre-allocating 4 MiB.
        let body_listener = TcpListener::bind("127.0.0.1:0").expect("bind slowloris body server");
        let body_addr = body_listener.local_addr().expect("local addr");
        let (body_stop_tx, body_stop_rx) = mpsc::channel::<()>();

        let body_srv = std::thread::spawn(move || {
            let (mut stream, _) = body_listener.accept().expect("accept");
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req);
            let hdr = format!(
                "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n",
                crate::airplay2::http::MAX_HTTP_BODY_BYTES
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.flush();
            for _ in 0..40 {
                if body_stop_rx.try_recv().is_ok() {
                    break;
                }
                if stream.write_all(b"A").is_err() {
                    break;
                }
                let _ = stream.flush();
                std::thread::sleep(Duration::from_millis(35));
            }
        });

        let body_started = Instant::now();
        let body_err = probe_direct_ip(&body_addr.to_string(), Duration::from_millis(200))
            .expect_err("slowloris body trickle must time out");
        let body_elapsed = body_started.elapsed();
        let _ = body_stop_tx.send(());
        body_srv.join().expect("join body trickle server");

        assert!(
            body_elapsed < Duration::from_millis(700),
            "slowloris body trickle exceeded total deadline bound: {body_elapsed:?} (err={body_err:?})"
        );
    }

    #[test]
    fn test_probe_direct_ip_rejects_non_http_rtsp_status_line_and_handles_incremental_body() {
        use std::io::Write;
        use std::net::TcpListener;

        // 1. Non-HTTP/RTSP status lines must be rejected cleanly.
        for bad_reply in [
            "GARBAGE 200 OK\r\nContent-Length: 0\r\n\r\n",
            "SSH-2.0-OpenSSH 200\r\n\r\n",
            "HTTP/ 200 OK\r\nContent-Length: 0\r\n\r\n",
            "RTSP/1.0 2000 OK\r\nContent-Length: 0\r\n\r\n",
            " HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind bad proto server");
            let addr = listener.local_addr().expect("local addr");
            let reply = bad_reply.to_string();
            let srv = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req);
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            });

            let err = probe_direct_ip(&addr.to_string(), Duration::from_secs(1))
                .expect_err("non-HTTP/RTSP status line must fail");
            srv.join().expect("join bad proto server");
            assert!(
                matches!(err, CoreError::ProtocolParse(_)),
                "expected ProtocolParse for '{bad_reply:?}', got {err:?}"
            );
        }

        // 2. Valid bplist body larger than DIRECT_IP_BODY_INITIAL_CAP_BYTES (16 KiB) succeeds via
        //    incremental body growth.
        let mut big_dict = BTreeMap::new();
        big_dict.insert(
            "deviceID".to_string(),
            BplistValue::String("02:AA:BB:CC:DD:99".to_string()),
        );
        big_dict.insert(
            "name".to_string(),
            BplistValue::String("Conference TV".to_string()),
        );
        big_dict.insert(
            "model".to_string(),
            BplistValue::String("AppleTV14,1".to_string()),
        );
        big_dict.insert(
            "features".to_string(),
            BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
        );
        big_dict.insert(
            "padding".to_string(),
            BplistValue::Data(vec![0x5Au8; 24 * 1024]),
        );
        let big_body = encode_bplist(&BplistValue::Dict(big_dict));
        assert!(big_body.len() > DIRECT_IP_BODY_INITIAL_CAP_BYTES);

        let ok_listener = TcpListener::bind("127.0.0.1:0").expect("bind large valid server");
        let ok_addr = ok_listener.local_addr().expect("local addr");
        let srv_body = big_body.clone();
        let ok_srv = std::thread::spawn(move || {
            let (mut stream, _) = ok_listener.accept().expect("accept");
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req);
            let hdr = format!(
                "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                srv_body.len()
            );
            stream.write_all(hdr.as_bytes()).expect("write hdr");
            stream.write_all(&srv_body).expect("write body");
            stream.flush().expect("flush");
        });

        let dev = probe_direct_ip(&ok_addr.to_string(), Duration::from_secs(2))
            .expect("valid >16 KiB /info must parse");
        ok_srv.join().expect("join large valid server");
        assert_eq!(dev.id, "02:AA:BB:CC:DD:99");
        assert_eq!(dev.name, "Conference TV");
    }

    #[test]
    fn test_device_name_sanitization_strips_ansi_bidi_controls_and_caps_length() {
        let hostile = format!(
            "\x1b[31mEvil\x1b[0m \x1b]0;pwn\x07\u{202E}Living\u{2066}\t\r\n  Room\u{061C}\x00\x7f\u{0085} {}",
            "X".repeat(200)
        );
        let clean = sanitize_device_name(&hostile);
        assert_eq!(clean.chars().count(), MAX_SANITIZED_DEVICE_NAME_CHARS);
        assert!(clean.starts_with("Evil Living Room X"));
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{2066}'));
        assert!(!clean.contains('\u{061C}'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\0'));

        // Applied consistently on both mDNS from_txt and GET /info paths.
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let mdns_dev = DiscoveredDevice::from_txt(
            "02AABBCCDD01@\x1b[2J\u{202E}Kitchen\t\nTV",
            Some("\x1b[31mKitchen\u{202E}-TV.local."),
            ip,
            7000,
            &["model=\x1b[1mAppleTV14,1\x1b[0m".to_string()],
        );
        assert_eq!(mdns_dev.name, "Kitchen TV");
        assert_eq!(mdns_dev.host_name, "Kitchen-TV.local");
        assert_eq!(mdns_dev.model, "AppleTV14,1");

        let mut info_dict = BTreeMap::new();
        info_dict.insert(
            "deviceID".to_string(),
            BplistValue::String("02:AA:BB:CC:DD:01".to_string()),
        );
        info_dict.insert(
            "name".to_string(),
            BplistValue::String("\x1b]0;spoof\x07\u{202E}Office\r\nDisplay".to_string()),
        );
        info_dict.insert(
            "model".to_string(),
            BplistValue::String("LG\x1b[31m webOS\u{2067} TV".to_string()),
        );
        let info_dev =
            parse_get_info_response(&encode_bplist(&BplistValue::Dict(info_dict)), ip, 7000)
                .expect("sanitized /info");
        assert_eq!(info_dev.name, "Office Display");
        assert_eq!(info_dev.host_name, "Office-Display.local");
        assert_eq!(info_dev.model, "LG webOS TV");

        // Malformed RAOP instance with empty friendly part falls back to sanitized host stem
        // (ignoring placeholder hosts like localhost.local).
        let raop_host_fallback = DiscoveredDevice::from_txt(
            "AABBCCDDEE97@",
            Some("Bath-Speaker.LOCAL."),
            ip,
            5000,
            &["am=Sonos Roam".to_string()],
        );
        assert_eq!(raop_host_fallback.id, "AA:BB:CC:DD:EE:97");
        assert_eq!(raop_host_fallback.name, "Bath-Speaker");

        let raop_placeholder_host =
            DiscoveredDevice::from_txt("AABBCCDDEE98@", Some("localhost.local."), ip, 5000, &[]);
        assert_eq!(raop_placeholder_host.name, "Wireless Display");
    }

    #[test]
    fn test_direct_ip_scope_classification_and_ssrf_policy() {
        assert_eq!(
            classify_direct_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))),
            DirectIpScope::LanPrivate
        );
        assert_eq!(
            classify_direct_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12))),
            DirectIpScope::LanPrivate
        );
        assert_eq!(
            classify_direct_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 4, 2))),
            DirectIpScope::LanPrivate
        );
        assert_eq!(
            classify_direct_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9))),
            DirectIpScope::LanPrivate
        );
        assert_eq!(
            classify_direct_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 20))),
            DirectIpScope::LinkLocal
        );
        assert_eq!(
            classify_direct_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            DirectIpScope::Loopback
        );
        assert_eq!(
            classify_direct_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
            DirectIpScope::CloudMetadata
        );
        // IPv4-mapped IPv6 cloud metadata MUST NOT bypass classification!
        assert_eq!(
            classify_direct_ip(IpAddr::V6(Ipv6Addr::new(
                0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe
            ))),
            DirectIpScope::CloudMetadata
        );
        assert_eq!(
            classify_direct_ip(IpAddr::V6(Ipv6Addr::new(
                0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254
            ))),
            DirectIpScope::CloudMetadata
        );
        assert_eq!(
            classify_direct_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            DirectIpScope::PublicNonLan
        );

        // Cloud metadata is rejected outright even when allow_non_lan == true.
        assert!(matches!(
            probe_direct_ip_with_policy("169.254.169.254:7000", Duration::from_millis(50), true),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            probe_direct_ip_with_policy(
                "[::ffff:169.254.169.254]:7000",
                Duration::from_millis(50),
                true
            ),
            Err(CoreError::InvalidArgument(_))
        ));

        // Unspecified, multicast, and broadcast targets (including IPv4-mapped IPv6 forms)
        // are unconditionally rejected even when allow_non_lan == true.
        for blocked in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V6(Ipv4Addr::new(224, 0, 0, 1).to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv4Addr::BROADCAST.to_ipv6_mapped()),
        ] {
            assert!(
                matches!(
                    validate_direct_ip_target(blocked, true),
                    Err(CoreError::InvalidArgument(_))
                ),
                "expected unconditional rejection for {blocked}"
            );
        }

        // Public non-LAN target is blocked by default policy without touching the network.
        assert!(matches!(
            probe_direct_ip("93.184.216.34:7000", Duration::from_millis(50)),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_direct_ip_target(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), true),
            Ok(DirectIpScope::PublicNonLan)
        ));
    }
}
