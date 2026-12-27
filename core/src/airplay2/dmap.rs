// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure-Rust DMAP/DAAP Now-Playing metadata encoder/decoder, artwork validation, and
//! RTSP `SET_PARAMETER` playback progress formatting (`application/x-dmap-tagged`,
//! `image/png`, `image/jpeg`, `text/parameters`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::discovery::sanitize_untrusted_text;
use crate::error::CoreError;

/// Maximum Unicode scalar value length enforced on every DMAP string field (`minm`, `asar`, `asal`).
pub const MAX_DMAP_STRING_CHARS: usize = 256;
/// Maximum accepted DMAP wire payload length (`16 KiB`) when decoding untrusted receiver/peer payloads.
pub const MAX_DMAP_WIRE_BYTES: usize = 16 * 1024;
/// Maximum number of child atoms accepted inside a single `mlit` DMAP listing container.
pub const MAX_DMAP_CHILD_ATOMS: usize = 64;
/// Maximum allowed album artwork size (`2 MiB`) transmitted via RTSP `SET_PARAMETER`.
pub const MAX_ARTWORK_BYTES: usize = 2 * 1024 * 1024;

/// DMAP container atom: listing item (`mlit`).
pub const DMAP_TAG_LISTING_ITEM: [u8; 4] = *b"mlit";
/// DMAP child atom: item kind (`mikd`, 1-byte `2` = audio).
pub const DMAP_TAG_ITEM_KIND: [u8; 4] = *b"mikd";
/// DMAP child atom: item name / track title (`minm`).
pub const DMAP_TAG_ITEM_NAME: [u8; 4] = *b"minm";
/// DMAP child atom: song artist (`asar`).
pub const DMAP_TAG_SONG_ARTIST: [u8; 4] = *b"asar";
/// DMAP child atom: song album (`asal`).
pub const DMAP_TAG_SONG_ALBUM: [u8; 4] = *b"asal";
/// DMAP child atom: persistent 64-bit item ID (`mper`).
pub const DMAP_TAG_PERSISTENT_ID: [u8; 4] = *b"mper";

/// RTSP `Content-Type` for DMAP/DAAP tagged metadata (`application/x-dmap-tagged`).
pub const MIME_DMAP_TAGGED: &str = "application/x-dmap-tagged";
/// RTSP `Content-Type` for PNG album artwork (`image/png`).
pub const MIME_IMAGE_PNG: &str = "image/png";
/// RTSP `Content-Type` for JPEG album artwork (`image/jpeg`).
pub const MIME_IMAGE_JPEG: &str = "image/jpeg";
/// RTSP `Content-Type` for text parameter bodies (`text/parameters`).
pub const MIME_TEXT_PARAMETERS: &str = "text/parameters";

/// Now-Playing track metadata carried over encrypted AirPlay 2 RTSP `SET_PARAMETER`
/// (`Content-Type: application/x-dmap-tagged`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NowPlayingMetadata {
    /// Track title (`minm`), sanitized and capped to [`MAX_DMAP_STRING_CHARS`].
    pub title: String,
    /// Optional artist name (`asar`), sanitized and capped to [`MAX_DMAP_STRING_CHARS`].
    #[serde(default)]
    pub artist: Option<String>,
    /// Optional album name (`asal`), sanitized and capped to [`MAX_DMAP_STRING_CHARS`].
    #[serde(default)]
    pub album: Option<String>,
    /// Optional 64-bit persistent track identifier (`mper`).
    #[serde(default)]
    pub persistent_id: Option<u64>,
}

impl NowPlayingMetadata {
    /// Creates a new [`NowPlayingMetadata`] descriptor with the given track title.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            artist: None,
            album: None,
            persistent_id: None,
        }
    }

    /// Sets the track artist (`asar`).
    pub fn with_artist(mut self, artist: impl Into<String>) -> Self {
        let s = artist.into();
        self.artist = (!s.trim().is_empty()).then_some(s);
        self
    }

    /// Sets the album name (`asal`).
    pub fn with_album(mut self, album: impl Into<String>) -> Self {
        let s = album.into();
        self.album = (!s.trim().is_empty()).then_some(s);
        self
    }

    /// Sets the optional 64-bit persistent identifier (`mper`).
    pub const fn with_persistent_id(mut self, id: u64) -> Self {
        self.persistent_id = Some(id);
        self
    }
}

/// RTP-timestamp playback progress descriptor sent via RTSP `SET_PARAMETER`
/// (`Content-Type: text/parameters`, body `"progress: <start>/<curr>/<end>\r\n"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybackProgress {
    /// RTP timestamp corresponding to track position `0`.
    pub start_rtp: u32,
    /// Current RTP timestamp corresponding to live playhead position.
    pub current_rtp: u32,
    /// RTP timestamp corresponding to track end.
    pub end_rtp: u32,
}

impl PlaybackProgress {
    /// Constructs an explicit RTP playback progress triple.
    pub const fn new(start_rtp: u32, current_rtp: u32, end_rtp: u32) -> Self {
        Self {
            start_rtp,
            current_rtp,
            end_rtp,
        }
    }

    /// Computes a [`PlaybackProgress`] triple from live `current_rtp`, track position and total
    /// length in microseconds (as exposed by MPRIS2 `Position` and `mpris:length`), and the
    /// active audio `sample_rate` (`44,100` or `48,000 Hz`).
    pub fn from_position_and_length_us(
        current_rtp: u32,
        position_us: u64,
        length_us: u64,
        sample_rate: u32,
    ) -> Self {
        let sr = u128::from(sample_rate.max(1));
        let clamped_pos = if length_us > 0 {
            position_us.min(length_us)
        } else {
            position_us
        };
        let pos_samples = ((u128::from(clamped_pos) * sr) / 1_000_000) as u32;
        let len_samples = ((u128::from(length_us) * sr) / 1_000_000) as u32;
        let start_rtp = current_rtp.wrapping_sub(pos_samples);
        let end_rtp = start_rtp.wrapping_add(len_samples);
        Self {
            start_rtp,
            current_rtp,
            end_rtp,
        }
    }

    /// Formats the AirPlay `text/parameters` progress payload (`"progress: start/curr/end\r\n"`).
    pub fn format_parameter(&self) -> String {
        format!(
            "progress: {}/{}/{}\r\n",
            self.start_rtp, self.current_rtp, self.end_rtp
        )
    }

    /// Parses an AirPlay `text/parameters` progress payload (`"progress: start/curr/end\r\n"`).
    pub fn parse_parameter(raw: &str) -> Result<Self, CoreError> {
        if raw.len() > 256 {
            return Err(CoreError::ProtocolParse(
                "progress parameter payload exceeds 256-byte limit".to_string(),
            ));
        }
        let line = raw
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or_else(|| {
                CoreError::ProtocolParse("empty progress parameter payload".to_string())
            })?;
        let rest = line
            .strip_prefix("progress:")
            .or_else(|| line.strip_prefix("Progress:"))
            .map(str::trim)
            .ok_or_else(|| {
                CoreError::ProtocolParse(format!("missing 'progress:' prefix in '{line}'"))
            })?;
        let mut parts = rest.split('/');
        let start_s = parts.next().ok_or_else(|| {
            CoreError::ProtocolParse("progress parameter missing start RTP".to_string())
        })?;
        let curr_s = parts.next().ok_or_else(|| {
            CoreError::ProtocolParse("progress parameter missing current RTP".to_string())
        })?;
        let end_s = parts.next().ok_or_else(|| {
            CoreError::ProtocolParse("progress parameter missing end RTP".to_string())
        })?;
        if parts.next().is_some() {
            return Err(CoreError::ProtocolParse(
                "progress parameter contains unexpected extra '/' components".to_string(),
            ));
        }
        let start_rtp = start_s.trim().parse::<u32>().map_err(|e| {
            CoreError::ProtocolParse(format!("invalid progress start RTP '{start_s}': {e}"))
        })?;
        let current_rtp = curr_s.trim().parse::<u32>().map_err(|e| {
            CoreError::ProtocolParse(format!("invalid progress current RTP '{curr_s}': {e}"))
        })?;
        let end_rtp = end_s.trim().parse::<u32>().map_err(|e| {
            CoreError::ProtocolParse(format!("invalid progress end RTP '{end_s}': {e}"))
        })?;
        Ok(Self {
            start_rtp,
            current_rtp,
            end_rtp,
        })
    }
}

/// Sanitizes an untrusted DMAP metadata string (stripping ANSI/C0/C1/BiDi controls, collapsing
/// whitespace, and capping length to [`MAX_DMAP_STRING_CHARS`]).
pub fn sanitize_dmap_string(raw: &str) -> String {
    sanitize_untrusted_text(raw, MAX_DMAP_STRING_CHARS)
}

fn append_dmap_atom(buf: &mut Vec<u8>, tag: [u8; 4], payload: &[u8]) {
    buf.extend_from_slice(&tag);
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&payload[..len as usize]);
}

/// Encodes [`NowPlayingMetadata`] into an AirPlay 2 DMAP/DAAP `mlit` container wrapping:
/// - `mikd` (`2` = audio item kind),
/// - `minm` (sanitized UTF-8 title, `<= 256` chars),
/// - `asar` (optional sanitized UTF-8 artist, `<= 256` chars),
/// - `asal` (optional sanitized UTF-8 album, `<= 256` chars),
/// - `mper` (optional 8-byte big-endian `u64` persistent item ID).
pub fn encode_dmap_listing(meta: &NowPlayingMetadata) -> Vec<u8> {
    let clean_title = sanitize_dmap_string(&meta.title);
    let clean_artist = meta
        .artist
        .as_deref()
        .map(sanitize_dmap_string)
        .filter(|s| !s.is_empty());
    let clean_album = meta
        .album
        .as_deref()
        .map(sanitize_dmap_string)
        .filter(|s| !s.is_empty());

    let mut inner = Vec::with_capacity(
        64 + clean_title.len()
            + clean_artist.as_ref().map_or(0, String::len)
            + clean_album.as_ref().map_or(0, String::len),
    );
    append_dmap_atom(&mut inner, DMAP_TAG_ITEM_KIND, &[2u8]);
    append_dmap_atom(&mut inner, DMAP_TAG_ITEM_NAME, clean_title.as_bytes());
    if let Some(artist) = clean_artist.as_deref() {
        append_dmap_atom(&mut inner, DMAP_TAG_SONG_ARTIST, artist.as_bytes());
    }
    if let Some(album) = clean_album.as_deref() {
        append_dmap_atom(&mut inner, DMAP_TAG_SONG_ALBUM, album.as_bytes());
    }
    if let Some(pid) = meta.persistent_id {
        append_dmap_atom(&mut inner, DMAP_TAG_PERSISTENT_ID, &pid.to_be_bytes());
    }

    let mut out = Vec::with_capacity(8 + inner.len());
    append_dmap_atom(&mut out, DMAP_TAG_LISTING_ITEM, &inner);
    out
}

/// Decodes a DMAP/DAAP `mlit` container into sanitized [`NowPlayingMetadata`], strictly validating
/// bounds, UTF-8, and atom count against adversarial inputs.
pub fn decode_dmap_listing(data: &[u8]) -> Result<NowPlayingMetadata, CoreError> {
    if data.len() < 8 {
        return Err(CoreError::ProtocolParse(format!(
            "DMAP payload too short ({} bytes, minimum 8)",
            data.len()
        )));
    }
    if data.len() > MAX_DMAP_WIRE_BYTES {
        return Err(CoreError::ProtocolParse(format!(
            "DMAP payload length {} exceeds maximum {MAX_DMAP_WIRE_BYTES} bytes",
            data.len()
        )));
    }
    if data[0..4] != DMAP_TAG_LISTING_ITEM {
        return Err(CoreError::ProtocolParse(
            "DMAP payload root container must be 'mlit'".to_string(),
        ));
    }
    let outer_len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let Some(expected_total) = 8usize.checked_add(outer_len) else {
        return Err(CoreError::ProtocolParse(
            "DMAP outer container length overflow".to_string(),
        ));
    };
    if expected_total != data.len() {
        return Err(CoreError::ProtocolParse(format!(
            "DMAP outer container length mismatch: declared {outer_len}, actual {}",
            data.len().saturating_sub(8)
        )));
    }

    let inner = &data[8..];
    let mut pos = 0usize;
    let mut atoms = 0usize;
    let mut title: Option<String> = None;
    let mut artist: Option<String> = None;
    let mut album: Option<String> = None;
    let mut persistent_id: Option<u64> = None;

    while pos < inner.len() {
        atoms += 1;
        if atoms > MAX_DMAP_CHILD_ATOMS {
            return Err(CoreError::ProtocolParse(format!(
                "DMAP listing exceeds maximum {MAX_DMAP_CHILD_ATOMS} child atoms"
            )));
        }
        let Some(val_start) = pos.checked_add(8) else {
            return Err(CoreError::ProtocolParse(
                "DMAP atom header offset overflow".to_string(),
            ));
        };
        if val_start > inner.len() {
            return Err(CoreError::ProtocolParse(
                "truncated DMAP child atom header".to_string(),
            ));
        }
        let tag = [inner[pos], inner[pos + 1], inner[pos + 2], inner[pos + 3]];
        let atom_len = u32::from_be_bytes([
            inner[pos + 4],
            inner[pos + 5],
            inner[pos + 6],
            inner[pos + 7],
        ]) as usize;
        let Some(val_end) = val_start.checked_add(atom_len) else {
            return Err(CoreError::ProtocolParse(
                "DMAP child atom length overflow".to_string(),
            ));
        };
        if val_end > inner.len() {
            return Err(CoreError::ProtocolParse(format!(
                "truncated DMAP child atom payload (declared {atom_len}, remaining {})",
                inner.len().saturating_sub(val_start)
            )));
        }
        let val = &inner[val_start..val_end];
        match tag {
            DMAP_TAG_ITEM_NAME => {
                let s = std::str::from_utf8(val).map_err(|e| {
                    CoreError::ProtocolParse(format!("invalid UTF-8 in DMAP 'minm': {e}"))
                })?;
                title = Some(sanitize_dmap_string(s));
            }
            DMAP_TAG_SONG_ARTIST => {
                let s = std::str::from_utf8(val).map_err(|e| {
                    CoreError::ProtocolParse(format!("invalid UTF-8 in DMAP 'asar': {e}"))
                })?;
                let clean = sanitize_dmap_string(s);
                artist = (!clean.is_empty()).then_some(clean);
            }
            DMAP_TAG_SONG_ALBUM => {
                let s = std::str::from_utf8(val).map_err(|e| {
                    CoreError::ProtocolParse(format!("invalid UTF-8 in DMAP 'asal': {e}"))
                })?;
                let clean = sanitize_dmap_string(s);
                album = (!clean.is_empty()).then_some(clean);
            }
            DMAP_TAG_PERSISTENT_ID => {
                if val.len() != 8 {
                    return Err(CoreError::ProtocolParse(format!(
                        "DMAP 'mper' persistent ID must be 8 bytes, got {}",
                        val.len()
                    )));
                }
                persistent_id = Some(u64::from_be_bytes([
                    val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7],
                ]));
            }
            _ => {}
        }
        pos = val_end;
    }

    Ok(NowPlayingMetadata {
        title: title.unwrap_or_default(),
        artist,
        album,
        persistent_id,
    })
}

/// Validates an album artwork MIME type (`image/png` or `image/jpeg`) and byte length
/// (`1..=MAX_ARTWORK_BYTES`), returning the canonical static MIME string safe for RTSP headers.
pub fn validate_artwork_payload(
    mime_type: &str,
    image_bytes: &[u8],
) -> Result<&'static str, CoreError> {
    let canonical_mime = match mime_type.trim().to_ascii_lowercase().as_str() {
        "image/png" => MIME_IMAGE_PNG,
        "image/jpeg" | "image/jpg" => MIME_IMAGE_JPEG,
        other => {
            return Err(CoreError::InvalidArgument(format!(
                "unsupported artwork MIME type '{other}' (expected image/png or image/jpeg)"
            )));
        }
    };
    if image_bytes.is_empty() {
        return Err(CoreError::InvalidArgument(
            "artwork payload cannot be empty".to_string(),
        ));
    }
    if image_bytes.len() > MAX_ARTWORK_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "artwork payload length {} exceeds maximum {MAX_ARTWORK_BYTES} bytes",
            image_bytes.len()
        )));
    }
    Ok(canonical_mime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dmap_encode_decode_roundtrip_sanitization_and_length_cap() {
        let long_title = format!(
            "\x1b[31mNow\u{202E}Playing\x07\t{}\n",
            "A".repeat(MAX_DMAP_STRING_CHARS + 50)
        );
        let meta = NowPlayingMetadata::new(long_title)
            .with_artist("  \x1b]0;evil\x07Artist\u{2066} Name  ")
            .with_album("Album\r\nTitle\u{061C}")
            .with_persistent_id(0x0102_0304_0506_0708);

        let encoded = encode_dmap_listing(&meta);
        assert_eq!(&encoded[..4], b"mlit");
        let decoded = decode_dmap_listing(&encoded).expect("decode dmap");

        assert_eq!(decoded.title.chars().count(), MAX_DMAP_STRING_CHARS);
        assert!(decoded.title.starts_with("NowPlaying "));
        assert!(!decoded.title.contains('\x1b'));
        assert!(!decoded.title.contains('\u{202E}'));
        assert_eq!(decoded.artist.as_deref(), Some("Artist Name"));
        assert_eq!(decoded.album.as_deref(), Some("Album Title"));
        assert_eq!(decoded.persistent_id, Some(0x0102_0304_0506_0708));
    }

    #[test]
    fn test_playback_progress_formatting_parsing_and_microsecond_conversion() {
        let prog = PlaybackProgress::from_position_and_length_us(
            1_000_000,
            10_000_000,  // 10s
            180_000_000, // 180s
            44_100,
        );
        assert_eq!(prog.start_rtp, 1_000_000 - 441_000);
        assert_eq!(prog.current_rtp, 1_000_000);
        assert_eq!(prog.end_rtp, prog.start_rtp.wrapping_add(180 * 44_100));

        let wire = prog.format_parameter();
        assert_eq!(wire, "progress: 559000/1000000/8497000\r\n");
        assert_eq!(
            PlaybackProgress::parse_parameter(&wire).expect("parse progress"),
            prog
        );

        assert!(PlaybackProgress::parse_parameter("volume: 0.0\r\n").is_err());
        assert!(PlaybackProgress::parse_parameter("progress: 1/2/3/4\r\n").is_err());
        assert!(PlaybackProgress::parse_parameter("progress: -1/2/3\r\n").is_err());
    }

    #[test]
    fn test_dmap_decode_rejects_malformed_and_oversized_inputs() {
        assert!(decode_dmap_listing(b"").is_err());
        assert!(decode_dmap_listing(b"mlit\x00\x00").is_err());
        assert!(decode_dmap_listing(b"xxxx\x00\x00\x00\x00").is_err());
        // Outer length overflow / mismatch
        assert!(decode_dmap_listing(b"mlit\xFF\xFF\xFF\xFF").is_err());
        // Child atom truncated
        assert!(decode_dmap_listing(b"mlit\x00\x00\x00\x05minm\x00").is_err());
        // Child atom length beyond container
        assert!(decode_dmap_listing(b"mlit\x00\x00\x00\x08minm\x00\x00\x00\x09").is_err());
        // Invalid mper length
        assert!(decode_dmap_listing(b"mlit\x00\x00\x00\x0Amper\x00\x00\x00\x02\x01\x02").is_err());
        // Invalid UTF-8 in minm
        assert!(decode_dmap_listing(b"mlit\x00\x00\x00\x0Aminm\x00\x00\x00\x02\xFF\xFE").is_err());
    }

    #[test]
    fn test_validate_artwork_payload() {
        assert_eq!(
            validate_artwork_payload("image/png", &[0x89, 0x50, 0x4E, 0x47]).expect("png"),
            MIME_IMAGE_PNG
        );
        assert_eq!(
            validate_artwork_payload(" IMAGE/JPEG ", &[0xFF, 0xD8, 0xFF]).expect("jpeg"),
            MIME_IMAGE_JPEG
        );
        assert!(validate_artwork_payload("image/png\r\nX-Injected: 1", &[1, 2]).is_err());
        assert!(validate_artwork_payload("image/svg+xml", &[1, 2]).is_err());
        assert!(validate_artwork_payload("image/png", &[]).is_err());
    }
}
