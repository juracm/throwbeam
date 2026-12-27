// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! MPRIS2 "Now Playing" watcher and zero-SSRF local cover-art sanitizer.
//!
//! Discovers `org.mpris.MediaPlayer2.*` players on the Linux session D-Bus (`zbus`),
//! selects the best active player (`Playing` preferred over `Paused`), debounces rapid
//! track skips (~250 ms), sanitizes metadata strings (`<= 256` chars, stripping control,
//! ANSI escape, and Unicode BiDi override characters), and safely converts local `file://`
//! cover art into clean, metadata-stripped PNG bytes (`<= 512x512`).
//!
//! # Artwork Security Policy
//!
//! - **Zero network / zero SSRF:** `http://`, `https://`, `data:`, and all non-`file://`
//!   `mpris:artUrl` schemes are strictly rejected without making any network request.
//! - **Local path hardening:** `file://` URIs must have an empty or `localhost` authority,
//!   valid percent-encoding with no NUL bytes, an absolute path with zero `..` components,
//!   must not point into `/proc`, `/sys`, or `/dev`, and must refer to a regular file
//!   (symlinks and special files are rejected via `symlink_metadata()` + `O_NOFOLLOW | O_NONBLOCK`).
//! - **Decompression-bomb resistance:** raw files are capped at `<= 2 MiB`; PNG and JPEG
//!   headers are inspected before full pixel allocation and rejected if width/height exceed
//!   `1024x1024` (`1_048_576` pixels).
//! - **Metadata stripping:** decoded pixels are resized in pure safe Rust to `<= 512x512`
//!   and re-encoded via `png` so zero EXIF/ICC/text chunks ever leave the host.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read};
use std::num::NonZeroUsize;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use zbus::fdo::DBusProxy;
use zbus::message::Type as DbusMessageType;
use zbus::{Connection, MatchRule, MessageStream, OwnedVariant, Variant};
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

/// MPRIS2 bus-name prefix for media players.
pub const MPRIS_BUS_PREFIX: &str = "org.mpris.MediaPlayer2.";
const MPRIS_OBJECT_PATH: &str = "/org/mpris/MediaPlayer2";
const MPRIS_PLAYER_INTERFACE: &str = "org.mpris.MediaPlayer2.Player";
const DBUS_PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";

/// Debounce window coalescing rapid track skips and split metadata/artwork D-Bus signals.
pub const MPRIS_DEBOUNCE_WINDOW: Duration = Duration::from_millis(250);

/// Maximum character length for sanitized `title`, `artist`, and `album` strings.
pub const MAX_MPRIS_TEXT_CHARS: usize = 256;

/// Maximum raw local cover-art file size read from disk (`2 MiB`).
pub const MAX_ARTWORK_RAW_BYTES: usize = 2 * 1024 * 1024;

/// Maximum decoded image width or height accepted before allocation (decompression-bomb cap).
pub const MAX_ARTWORK_DECODE_DIM: u32 = 1024;

/// Maximum total pixel count (`width * height`) accepted before allocation (`1024 * 1024`).
pub const MAX_ARTWORK_DECODE_PIXELS: u64 = 1_048_576;

/// Maximum width or height of re-encoded output cover art PNG.
pub const MAX_ARTWORK_OUTPUT_DIM: u32 = 512;

/// Maximum encoded PNG output size emitted in [`NowPlayingUpdate::artwork_png`] (`512 KiB`,
/// matching `throwbeam-core`'s AirPlay 2 RTSP `SET_PARAMETER` artwork payload cap).
pub const MAX_ARTWORK_ENCODED_PNG_BYTES: usize = 512 * 1024;

const MAX_PNG_DECODER_MEMORY_BYTES: usize = 8 * 1024 * 1024;
const MPRIS_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const MPRIS_CALL_TIMEOUT: Duration = Duration::from_millis(400);
const MPRIS_CHANNEL_CAPACITY: usize = 16;
const MPRIS_SIGNAL_QUEUE_CAPACITY: usize = 256;
const MAX_TRACKED_PLAYERS: usize = 32;

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const JPEG_MAGIC: [u8; 3] = [0xFF, 0xD8, 0xFF];

/// Privacy-safe MPRIS watcher readiness diagnostics for `doctor` (never contains track titles,
/// artist/album names, player instance IDs, or cover-art paths).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MprisDiagnostics {
    /// Whether the session D-Bus allowed listing `org.mpris.MediaPlayer2.*` services.
    pub dbus_accessible: bool,
    /// Number of currently running MPRIS2 media players detected (count only).
    pub active_player_count: u32,
    /// Number of MPRIS2 players currently reporting `PlaybackStatus == "Playing"` (count only).
    pub playing_player_count: u32,
    /// Static artwork security policy descriptor.
    pub artwork_policy: String,
    /// Concise human-readable status summary (zero track/path PII).
    pub detail: String,
}

/// Sanitized "Now Playing" snapshot emitted by [`MprisWatcher`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NowPlayingUpdate {
    /// Sanitized track title (`<= 256` chars, control/BiDi stripped).
    pub title: String,
    /// Sanitized comma-joined artist string (`<= 256` chars, control/BiDi stripped).
    pub artist: String,
    /// Sanitized album title (`<= 256` chars, control/BiDi stripped).
    pub album: String,
    /// Current playback position in microseconds (`>= 0`).
    pub position_us: i64,
    /// Total track duration in microseconds (`>= 0`, or `0` if unknown/live stream).
    pub length_us: i64,
    /// `true` when `PlaybackStatus == "Playing"`.
    pub playing: bool,
    /// Sanitized, metadata-stripped PNG cover art (`<= 512x512`), or `None` if unavailable/rejected.
    pub artwork_png: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PlaybackState {
    Stopped = 0,
    Paused = 1,
    Playing = 2,
}

impl PlaybackState {
    fn from_mpris_str(s: &str) -> Self {
        match s.trim() {
            "Playing" => Self::Playing,
            "Paused" => Self::Paused,
            _ => Self::Stopped,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlayerSnapshot {
    bus_name: String,
    playback: PlaybackState,
    title: String,
    artist: String,
    album: String,
    position_us: i64,
    length_us: i64,
    art_url: Option<String>,
    last_updated_seq: u64,
}

impl Default for PlayerSnapshot {
    fn default() -> Self {
        Self {
            bus_name: String::new(),
            playback: PlaybackState::Stopped,
            title: String::new(),
            artist: String::new(),
            album: String::new(),
            position_us: 0,
            length_us: 0,
            art_url: None,
            last_updated_seq: 0,
        }
    }
}

impl PlayerSnapshot {
    fn has_metadata(&self) -> bool {
        !self.title.is_empty() || !self.artist.is_empty() || !self.album.is_empty()
    }
}

/// Sanitizes untrusted MPRIS metadata strings (`title`, `artist`, `album`):
/// - Strips ANSI CSI (`ESC [ ...`) and OSC (`ESC ] ...`) escape sequences.
/// - Strips C0 (`U+0000..=U+001F`), DEL (`U+007F`), and C1 (`U+0080..=U+009F`) control chars.
/// - Strips Unicode BiDi override/isolate/directional mark chars (`U+202A..=U+202E`,
///   `U+2066..=U+2069`, `U+061C`, `U+200E`, `U+200F`).
/// - Collapses whitespace runs to a single ASCII space and trims leading/trailing whitespace.
/// - Caps output length to [`MAX_MPRIS_TEXT_CHARS`] (`256`) Unicode scalar values.
pub fn sanitize_mpris_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_MPRIS_TEXT_CHARS));
    let mut chars = raw.chars().peekable();
    let mut pending_space = false;
    let mut char_count = 0usize;

    while let Some(ch) = chars.next() {
        if char_count >= MAX_MPRIS_TEXT_CHARS {
            break;
        }
        // Strip ANSI escape sequences completely (`ESC [ ... final`, `ESC ] ... BEL/ST`).
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }

        if is_forbidden_control_or_bidi(ch) {
            continue;
        }

        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }

        if pending_space {
            if char_count + 1 >= MAX_MPRIS_TEXT_CHARS {
                break;
            }
            out.push(' ');
            char_count += 1;
            pending_space = false;
        }
        out.push(ch);
        char_count += 1;
    }

    out
}

#[inline]
fn is_forbidden_control_or_bidi(ch: char) -> bool {
    let cp = ch as u32;
    // Allow whitespace controls (`\t`, `\n`, `\r`) to be handled by whitespace collapsing instead
    // of smashing adjacent words together.
    if matches!(ch, '\t' | '\n' | '\r') {
        return false;
    }
    (cp <= 0x001F)
        || (0x007F..=0x009F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
        || matches!(cp, 0x061C | 0x200E | 0x200F)
}

/// Strictly validates and decodes a local `file://` `mpris:artUrl` URI into a local filesystem
/// path.
///
/// Rejects:
/// - Any non-`file://` scheme (`http://`, `https://`, `data:`, `ftp://`, bare paths, etc.)
/// - Non-local authorities (anything other than empty host `file:///...` or `file://localhost/...`)
/// - Malformed percent-encoding or NUL (`%00` / `\0`) bytes
/// - Non-absolute paths or any `..` parent-directory traversal component
/// - Kernel pseudo-filesystems (`/proc`, `/sys`, `/dev`)
pub fn parse_safe_local_art_url(art_url: &str) -> Option<PathBuf> {
    let trimmed = art_url.trim();
    if trimmed.len() < 8 || trimmed.len() > 4096 {
        return None;
    }
    // Case-insensitive scheme check for exact `file://`
    let (scheme, rest) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("file") {
        return None;
    }

    // Strip any unescaped URI query (`?`) or fragment (`#`) before percent-decoding.
    let authority_and_path = rest.split(['?', '#']).next()?;

    // Extract authority vs path: must be either `file:///path` (empty host) or
    // `file://localhost/path`. Reject remote hosts like `file://192.168.1.1/share`.
    let raw_path = if authority_and_path.starts_with('/') {
        authority_and_path
    } else {
        let slash_idx = authority_and_path.find('/')?;
        let host = &authority_and_path[..slash_idx];
        if !host.eq_ignore_ascii_case("localhost") {
            return None;
        }
        &authority_and_path[slash_idx..]
    };

    let decoded_bytes = percent_decode_strict(raw_path)?;
    if decoded_bytes.is_empty() || decoded_bytes.contains(&0) {
        return None;
    }

    let path = PathBuf::from(OsString::from_vec(decoded_bytes));
    if !path.is_absolute() {
        return None;
    }

    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return None;
        }
    }

    // Defense-in-depth: never open kernel pseudo-filesystems as cover art.
    if path.starts_with("/proc") || path.starts_with("/sys") || path.starts_with("/dev") {
        return None;
    }

    Some(path)
}

fn percent_decode_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return None;
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            let decoded = (hi << 4) | lo;
            if decoded == 0 {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some(out)
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Loads, validates, decodes, downscales (`<= 512x512`), and re-encodes a local `file://`
/// `mpris:artUrl` as a clean metadata-stripped PNG.
///
/// Returns `None` for any remote URL (`http://`, `https://`, `data:`), symlink, special file,
/// oversized file (`> 2 MiB`), unsupported format, or oversized/decompression-bomb dimensions
/// (`> 1024x1024`).
pub fn sanitize_artwork_from_art_url(art_url: &str) -> Option<Vec<u8>> {
    let path = parse_safe_local_art_url(art_url)?;
    sanitize_artwork_from_local_path(&path)
}

/// Reads and sanitizes a local artwork file path (enforcing symlink/regular-file checks and
/// `<= 2 MiB` bounded read) into a clean metadata-stripped PNG (`<= 512x512`).
pub fn sanitize_artwork_from_local_path(path: &Path) -> Option<Vec<u8>> {
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || path.starts_with("/proc")
        || path.starts_with("/sys")
        || path.starts_with("/dev")
    {
        return None;
    }

    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() == 0 || meta.len() > MAX_ARTWORK_RAW_BYTES as u64 {
        return None;
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;

    let fd_meta = file.metadata().ok()?;
    if !fd_meta.file_type().is_file() || fd_meta.len() > MAX_ARTWORK_RAW_BYTES as u64 {
        return None;
    }

    let mut raw = Vec::new();
    let limit = (MAX_ARTWORK_RAW_BYTES as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut raw).ok()?;
    if raw.is_empty() || raw.len() > MAX_ARTWORK_RAW_BYTES {
        return None;
    }

    sanitize_artwork_bytes(&raw)
}

/// Validates, decodes (PNG or JPEG), downscales (`<= 512x512`), and re-encodes raw artwork
/// bytes into a clean metadata-stripped PNG.
///
/// Enforces:
/// - Raw input `<= 2 MiB`
/// - Magic-byte sniff for PNG or JPEG only
/// - Decoded dimensions `1..=1024` in both width and height and total pixels `<= 1_048_576`
///   checked **before** pixel buffer allocation
/// - Safe-Rust aspect-preserving downscaling to `<= 512x512`
/// - Clean PNG re-encoding containing zero EXIF/ICC/text/time chunks
pub fn sanitize_artwork_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() || raw.len() > MAX_ARTWORK_RAW_BYTES {
        return None;
    }

    let decoded = if raw.starts_with(&PNG_MAGIC) {
        decode_bounded_png_to_rgba8(raw)?
    } else if raw.starts_with(&JPEG_MAGIC) {
        decode_bounded_jpeg_to_rgba8(raw)?
    } else {
        return None;
    };

    let (target_w, target_h) = compute_bounded_dimensions(decoded.width, decoded.height)?;
    let resized = if target_w == decoded.width && target_h == decoded.height {
        decoded
    } else {
        resize_rgba8_area(&decoded, target_w, target_h)?
    };

    if let Some(png) = encode_clean_png(&resized, png::Compression::Fast) {
        return Some(png);
    }
    if let Some(png) = encode_clean_png(&resized, png::Compression::Best) {
        return Some(png);
    }
    // High-entropy 512x512 images can occasionally exceed 512 KiB as lossless PNG; step down once
    // to <= 320px so legitimate cover art still fits cleanly within core's 512 KiB RTSP limit.
    let (small_w, small_h) = compute_bounded_dimensions_to(resized.width, resized.height, 320)?;
    let smaller = resize_rgba8_area(&resized, small_w, small_h)?;
    encode_clean_png(&smaller, png::Compression::Best)
}

struct RgbaImage {
    width: u32,
    height: u32,
    /// Tightly packed `width * height * 4` RGBA8 pixels.
    pixels: Vec<u8>,
}

fn validate_decode_dimensions(width: u32, height: u32) -> Option<usize> {
    if width == 0
        || height == 0
        || width > MAX_ARTWORK_DECODE_DIM
        || height > MAX_ARTWORK_DECODE_DIM
    {
        return None;
    }
    let pixels = u64::from(width).checked_mul(u64::from(height))?;
    if pixels > MAX_ARTWORK_DECODE_PIXELS {
        return None;
    }
    usize::try_from(pixels).ok()
}

fn decode_bounded_png_to_rgba8(raw: &[u8]) -> Option<RgbaImage> {
    let mut decoder = png::Decoder::new(Cursor::new(raw));
    decoder.set_limits(png::Limits {
        bytes: MAX_PNG_DECODER_MEMORY_BYTES,
    });
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);

    let mut reader = decoder.read_info().ok()?;
    let info = reader.info();
    let pixel_count = validate_decode_dimensions(info.width, info.height)?;

    let out_buf_size = reader.output_buffer_size();
    let max_rgba_bytes = pixel_count.checked_mul(4)?;
    if out_buf_size == 0 || out_buf_size > max_rgba_bytes {
        return None;
    }

    let mut frame_buf = vec![0u8; out_buf_size];
    let frame_info = reader.next_frame(&mut frame_buf).ok()?;
    let width = frame_info.width;
    let height = frame_info.height;
    let actual_pixels = validate_decode_dimensions(width, height)?;
    if frame_info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    let slice = frame_buf.get(..frame_info.buffer_size())?;

    let rgba = match frame_info.color_type {
        png::ColorType::Rgba => {
            if slice.len() != actual_pixels.checked_mul(4)? {
                return None;
            }
            slice.to_vec()
        }
        png::ColorType::Rgb => {
            if slice.len() != actual_pixels.checked_mul(3)? {
                return None;
            }
            let mut out = Vec::with_capacity(actual_pixels.checked_mul(4)?);
            for &[r, g, b] in slice.as_chunks::<3>().0 {
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
        png::ColorType::Grayscale => {
            if slice.len() != actual_pixels {
                return None;
            }
            let mut out = Vec::with_capacity(actual_pixels.checked_mul(4)?);
            for &g in slice {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            if slice.len() != actual_pixels.checked_mul(2)? {
                return None;
            }
            let mut out = Vec::with_capacity(actual_pixels.checked_mul(4)?);
            for &[g, a] in slice.as_chunks::<2>().0 {
                out.extend_from_slice(&[g, g, g, a]);
            }
            out
        }
        png::ColorType::Indexed => return None,
    };

    Some(RgbaImage {
        width,
        height,
        pixels: rgba,
    })
}

fn decode_bounded_jpeg_to_rgba8(raw: &[u8]) -> Option<RgbaImage> {
    let options = DecoderOptions::default()
        .set_max_width(MAX_ARTWORK_DECODE_DIM as usize)
        .set_max_height(MAX_ARTWORK_DECODE_DIM as usize)
        .jpeg_set_out_colorspace(ColorSpace::RGB);

    let mut decoder = JpegDecoder::new_with_options(raw, options);
    decoder.decode_headers().ok()?;
    let (w_usize, h_usize) = decoder.dimensions()?;
    let width = u32::try_from(w_usize).ok()?;
    let height = u32::try_from(h_usize).ok()?;
    let pixel_count = validate_decode_dimensions(width, height)?;

    let decoded = decoder.decode().ok()?;
    let out_cs = decoder.get_output_colorspace().unwrap_or(ColorSpace::RGB);

    let rgba = match out_cs {
        ColorSpace::RGBA => {
            if decoded.len() != pixel_count.checked_mul(4)? {
                return None;
            }
            decoded
        }
        ColorSpace::RGB => {
            if decoded.len() != pixel_count.checked_mul(3)? {
                return None;
            }
            let mut out = Vec::with_capacity(pixel_count.checked_mul(4)?);
            for &[r, g, b] in decoded.as_chunks::<3>().0 {
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
        ColorSpace::Luma => {
            if decoded.len() != pixel_count {
                return None;
            }
            let mut out = Vec::with_capacity(pixel_count.checked_mul(4)?);
            for &g in &decoded {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        ColorSpace::LumaA => {
            if decoded.len() != pixel_count.checked_mul(2)? {
                return None;
            }
            let mut out = Vec::with_capacity(pixel_count.checked_mul(4)?);
            for &[g, a] in decoded.as_chunks::<2>().0 {
                out.extend_from_slice(&[g, g, g, a]);
            }
            out
        }
        _ => return None,
    };

    Some(RgbaImage {
        width,
        height,
        pixels: rgba,
    })
}

/// Computes aspect-preserving target dimensions bounded by [`MAX_ARTWORK_OUTPUT_DIM`] (`512x512`).
pub(crate) fn compute_bounded_dimensions(src_w: u32, src_h: u32) -> Option<(u32, u32)> {
    compute_bounded_dimensions_to(src_w, src_h, MAX_ARTWORK_OUTPUT_DIM)
}

fn compute_bounded_dimensions_to(src_w: u32, src_h: u32, max_edge: u32) -> Option<(u32, u32)> {
    if src_w == 0 || src_h == 0 || max_edge == 0 {
        return None;
    }
    if src_w <= max_edge && src_h <= max_edge {
        return Some((src_w, src_h));
    }
    let max_dim = u64::from(max_edge);
    let sw = u64::from(src_w);
    let sh = u64::from(src_h);
    let (dst_w, dst_h) = if sw >= sh {
        let h = ((sh * max_dim) + (sw / 2)) / sw;
        (max_dim, h.clamp(1, max_dim))
    } else {
        let w = ((sw * max_dim) + (sh / 2)) / sh;
        (w.clamp(1, max_dim), max_dim)
    };
    Some((u32::try_from(dst_w).ok()?, u32::try_from(dst_h).ok()?))
}

/// Pure safe-Rust area-averaging RGBA8 downscaler (crisp anti-aliased downscaling with zero `unsafe`).
fn resize_rgba8_area(src: &RgbaImage, dst_w: u32, dst_h: u32) -> Option<RgbaImage> {
    let sw = usize::try_from(src.width).ok()?;
    let sh = usize::try_from(src.height).ok()?;
    let dw = usize::try_from(dst_w).ok()?;
    let dh = usize::try_from(dst_h).ok()?;
    if sw == 0 || sh == 0 || dw == 0 || dh == 0 {
        return None;
    }
    let expected_src = sw.checked_mul(sh)?.checked_mul(4)?;
    if src.pixels.len() != expected_src {
        return None;
    }

    let mut out = vec![0u8; dw.checked_mul(dh)?.checked_mul(4)?];

    for dy in 0..dh {
        let y0 = (dy * sh) / dh;
        let y1 = (((dy + 1) * sh) / dh).max(y0 + 1).min(sh);
        for dx in 0..dw {
            let x0 = (dx * sw) / dw;
            let x1 = (((dx + 1) * sw) / dw).max(x0 + 1).min(sw);

            let mut sum_r = 0u64;
            let mut sum_g = 0u64;
            let mut sum_b = 0u64;
            let mut sum_a = 0u64;
            let mut count = 0u64;

            for sy in y0..y1 {
                let row_off = sy * sw * 4;
                for sx in x0..x1 {
                    let off = row_off + sx * 4;
                    sum_r += u64::from(src.pixels[off]);
                    sum_g += u64::from(src.pixels[off + 1]);
                    sum_b += u64::from(src.pixels[off + 2]);
                    sum_a += u64::from(src.pixels[off + 3]);
                    count += 1;
                }
            }

            let dst_off = (dy * dw + dx) * 4;
            if count > 0 {
                let half = count / 2;
                out[dst_off] = ((sum_r + half) / count) as u8;
                out[dst_off + 1] = ((sum_g + half) / count) as u8;
                out[dst_off + 2] = ((sum_b + half) / count) as u8;
                out[dst_off + 3] = ((sum_a + half) / count) as u8;
            }
        }
    }

    Some(RgbaImage {
        width: dst_w,
        height: dst_h,
        pixels: out,
    })
}

/// Encodes an [`RgbaImage`] as a clean metadata-stripped PNG (RGB8 when fully opaque, RGBA8
/// otherwise; writes strictly `IHDR`, `IDAT`, `IEND` chunks with zero EXIF/ICC/text metadata).
fn encode_clean_png(img: &RgbaImage, compression: png::Compression) -> Option<Vec<u8>> {
    let pixel_count = usize::try_from(img.width)
        .ok()?
        .checked_mul(usize::try_from(img.height).ok()?)?;
    if img.pixels.len() != pixel_count.checked_mul(4)? {
        return None;
    }

    let fully_opaque = img.pixels.as_chunks::<4>().0.iter().all(|px| px[3] == 255);
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, img.width, img.height);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(compression);
        if fully_opaque {
            encoder.set_color(png::ColorType::Rgb);
            let mut rgb = Vec::with_capacity(pixel_count.checked_mul(3)?);
            for &[r, g, b, _] in img.pixels.as_chunks::<4>().0 {
                rgb.extend_from_slice(&[r, g, b]);
            }
            let mut writer = encoder.write_header().ok()?;
            writer.write_image_data(&rgb).ok()?;
            writer.finish().ok()?;
        } else {
            encoder.set_color(png::ColorType::Rgba);
            let mut writer = encoder.write_header().ok()?;
            writer.write_image_data(&img.pixels).ok()?;
            writer.finish().ok()?;
        }
    }

    if out.is_empty() || out.len() > MAX_ARTWORK_ENCODED_PNG_BYTES {
        return None;
    }
    Some(out)
}

/// Picks the preferred MPRIS2 player from `players`:
/// 1. Highest playback priority (`Playing` > `Paused` > `Stopped`).
/// 2. Non-empty metadata preferred over empty metadata within the same state.
/// 3. Most recently updated player, then deterministic bus name order.
fn select_preferred_player(players: &BTreeMap<String, PlayerSnapshot>) -> Option<&PlayerSnapshot> {
    players.values().max_by(|a, b| {
        a.playback
            .cmp(&b.playback)
            .then_with(|| a.has_metadata().cmp(&b.has_metadata()))
            .then_with(|| a.last_updated_seq.cmp(&b.last_updated_seq))
            .then_with(|| b.bus_name.cmp(&a.bus_name))
    })
}

fn extract_string_from_variant(val: &Variant<'_>) -> Option<String> {
    match val {
        Variant::Str(s) => Some(s.as_str().to_string()),
        Variant::Variant(inner) => extract_string_from_variant(inner),
        _ => None,
    }
}

fn extract_artists_from_variant(val: &Variant<'_>) -> Option<String> {
    match val {
        Variant::Array(arr) => {
            let mut parts = Vec::new();
            for item in arr.iter() {
                if let Some(s) = extract_string_from_variant(item) {
                    let clean = sanitize_mpris_text(&s);
                    if !clean.is_empty() {
                        parts.push(clean);
                    }
                }
            }
            Some(sanitize_mpris_text(&parts.join(", ")))
        }
        Variant::Str(s) => Some(sanitize_mpris_text(s.as_str())),
        Variant::Variant(inner) => extract_artists_from_variant(inner),
        _ => None,
    }
}

fn extract_i64_us_from_variant(val: &Variant<'_>) -> Option<i64> {
    match val {
        Variant::I64(n) => Some((*n).max(0)),
        Variant::U64(n) => Some(i64::try_from(*n).unwrap_or(i64::MAX)),
        Variant::I32(n) => Some(i64::from(*n).max(0)),
        Variant::U32(n) => Some(i64::from(*n)),
        Variant::Variant(inner) => extract_i64_us_from_variant(inner),
        _ => None,
    }
}

fn apply_mpris_metadata_dict(snapshot: &mut PlayerSnapshot, dict_val: &Variant<'_>) {
    let inner = match dict_val {
        Variant::Variant(v) => v.as_ref(),
        other => other,
    };
    let Variant::Dict(dict) = inner else {
        return;
    };

    let mut title = String::new();
    let mut artist = String::new();
    let mut album = String::new();
    let mut length_us = 0i64;
    let mut art_url: Option<String> = None;

    for (k, v) in dict.iter() {
        let Some(key_str) = extract_string_from_variant(k) else {
            continue;
        };
        match key_str.as_str() {
            "xesam:title" => {
                if let Some(s) = extract_string_from_variant(v) {
                    title = sanitize_mpris_text(&s);
                }
            }
            "xesam:artist" => {
                if let Some(s) = extract_artists_from_variant(v) {
                    artist = s;
                }
            }
            "xesam:album" => {
                if let Some(s) = extract_string_from_variant(v) {
                    album = sanitize_mpris_text(&s);
                }
            }
            "mpris:length" => {
                if let Some(len) = extract_i64_us_from_variant(v) {
                    length_us = len;
                }
            }
            "mpris:artUrl" => {
                if let Some(url) = extract_string_from_variant(v) {
                    let trimmed = url.trim();
                    if !trimmed.is_empty() {
                        art_url = Some(trimmed.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    snapshot.title = title;
    snapshot.artist = artist;
    snapshot.album = album;
    snapshot.length_us = length_us;
    snapshot.art_url = art_url;
}

fn apply_player_properties(
    snapshot: &mut PlayerSnapshot,
    props: &HashMap<String, OwnedVariant>,
    update_seq: u64,
) -> bool {
    let mut changed = false;
    if let Some(status_val) = props.get("PlaybackStatus") {
        if let Some(s) = extract_string_from_variant(status_val) {
            snapshot.playback = PlaybackState::from_mpris_str(&s);
            changed = true;
        }
    }
    if let Some(meta_val) = props.get("Metadata") {
        apply_mpris_metadata_dict(snapshot, meta_val);
        changed = true;
    }
    if let Some(pos_val) = props.get("Position") {
        if let Some(pos) = extract_i64_us_from_variant(pos_val) {
            snapshot.position_us = pos;
            changed = true;
        }
    }
    if changed {
        snapshot.last_updated_seq = update_seq;
    }
    changed
}

async fn fetch_player_snapshot(
    conn: &Connection,
    bus_name: &str,
    update_seq: u64,
) -> Option<PlayerSnapshot> {
    let reply = tokio::time::timeout(
        MPRIS_CALL_TIMEOUT,
        conn.call_method(
            Some(bus_name),
            MPRIS_OBJECT_PATH,
            Some(DBUS_PROPERTIES_INTERFACE),
            "GetAll",
            &(MPRIS_PLAYER_INTERFACE,),
        ),
    )
    .await
    .ok()?
    .ok()?;

    let props = reply
        .body()
        .deserialize::<HashMap<String, OwnedVariant>>()
        .ok()?;

    let mut snap = PlayerSnapshot {
        bus_name: bus_name.to_string(),
        last_updated_seq: update_seq,
        ..PlayerSnapshot::default()
    };
    apply_player_properties(&mut snap, &props, update_seq);
    Some(snap)
}

async fn fetch_player_position_us(conn: &Connection, bus_name: &str) -> Option<i64> {
    let reply = tokio::time::timeout(
        MPRIS_CALL_TIMEOUT,
        conn.call_method(
            Some(bus_name),
            MPRIS_OBJECT_PATH,
            Some(DBUS_PROPERTIES_INTERFACE),
            "Get",
            &(MPRIS_PLAYER_INTERFACE, "Position"),
        ),
    )
    .await
    .ok()?
    .ok()?;

    let owned = reply.body().deserialize::<OwnedVariant>().ok()?;
    extract_i64_us_from_variant(&owned)
}

async fn fetch_player_playback_status(conn: &Connection, bus_name: &str) -> Option<PlaybackState> {
    let reply = tokio::time::timeout(
        MPRIS_CALL_TIMEOUT,
        conn.call_method(
            Some(bus_name),
            MPRIS_OBJECT_PATH,
            Some(DBUS_PROPERTIES_INTERFACE),
            "Get",
            &(MPRIS_PLAYER_INTERFACE, "PlaybackStatus"),
        ),
    )
    .await
    .ok()?
    .ok()?;

    let owned = reply.body().deserialize::<OwnedVariant>().ok()?;
    extract_string_from_variant(&owned).map(|s| PlaybackState::from_mpris_str(&s))
}

/// Non-destructively probes session D-Bus MPRIS2 watcher readiness for `doctor`.
///
/// Strictly counts active/playing `org.mpris.MediaPlayer2.*` services without reading or
/// retaining track titles, artists, albums, bus names, or artwork file paths.
pub async fn probe_mpris_diagnostics() -> MprisDiagnostics {
    const ARTWORK_POLICY: &str = "local_file_only_png_reencode_max_512px_zero_ssrf";

    let probe = async {
        let Ok(conn) = Connection::session().await else {
            return MprisDiagnostics {
                dbus_accessible: false,
                active_player_count: 0,
                playing_player_count: 0,
                artwork_policy: ARTWORK_POLICY.to_string(),
                detail: "session D-Bus unavailable for MPRIS2 watching".to_string(),
            };
        };
        let Ok(dbus) = DBusProxy::new(&conn).await else {
            return MprisDiagnostics {
                dbus_accessible: false,
                active_player_count: 0,
                playing_player_count: 0,
                artwork_policy: ARTWORK_POLICY.to_string(),
                detail: "session D-Bus daemon proxy unavailable for MPRIS2 watching".to_string(),
            };
        };
        let Ok(names) = dbus.list_names().await else {
            return MprisDiagnostics {
                dbus_accessible: false,
                active_player_count: 0,
                playing_player_count: 0,
                artwork_policy: ARTWORK_POLICY.to_string(),
                detail: "MPRIS2 D-Bus enumeration denied or unavailable (sandboxed)".to_string(),
            };
        };

        let mpris_names: Vec<String> = names
            .into_iter()
            .map(|n| n.to_string())
            .filter(|n| n.starts_with(MPRIS_BUS_PREFIX))
            .take(MAX_TRACKED_PLAYERS)
            .collect();

        let active_player_count = u32::try_from(mpris_names.len()).unwrap_or(u32::MAX);
        let mut playing_player_count = 0u32;
        for name in &mpris_names {
            if fetch_player_playback_status(&conn, name).await == Some(PlaybackState::Playing) {
                playing_player_count = playing_player_count.saturating_add(1);
            }
        }

        let detail = format!(
            "MPRIS2 session bus ready ({active_player_count} player(s) detected, {playing_player_count} playing)"
        );
        MprisDiagnostics {
            dbus_accessible: true,
            active_player_count,
            playing_player_count,
            artwork_policy: ARTWORK_POLICY.to_string(),
            detail,
        }
    };

    tokio::time::timeout(MPRIS_PROBE_TIMEOUT, probe)
        .await
        .unwrap_or_else(|_| MprisDiagnostics {
            dbus_accessible: false,
            active_player_count: 0,
            playing_player_count: 0,
            artwork_policy: ARTWORK_POLICY.to_string(),
            detail: "MPRIS2 session bus probe timed out".to_string(),
        })
}

/// Async MPRIS2 watcher streaming debounced, sanitized [`NowPlayingUpdate`] events.
///
/// Degrades cleanly to an inactive no-op watcher (`is_active() == false`) when the session
/// D-Bus is unavailable or denies MPRIS2 access (e.g., restricted Flatpak sandboxes or CI hosts).
pub struct MprisWatcher {
    active: bool,
    updates_rx: mpsc::Receiver<NowPlayingUpdate>,
    watcher_task: Option<JoinHandle<()>>,
}

impl MprisWatcher {
    /// Starts watching `org.mpris.MediaPlayer2.*` players on the Linux session D-Bus.
    pub async fn start() -> Self {
        Self::start_with_debounce(MPRIS_DEBOUNCE_WINDOW).await
    }

    /// Starts watching MPRIS2 players with an explicit debounce duration.
    pub async fn start_with_debounce(debounce: Duration) -> Self {
        let (updates_tx, updates_rx) = mpsc::channel(MPRIS_CHANNEL_CAPACITY);

        let setup = tokio::time::timeout(Duration::from_secs(2), async {
            let conn = Connection::session().await?;
            let dbus = DBusProxy::new(&conn).await?;

            // Subscribe to NameOwnerChanged + PropertiesChanged + Seeked BEFORE ListNames so
            // players starting concurrently can never race ahead of match-rule registration.
            let props_rule = MatchRule::builder()
                .msg_type(DbusMessageType::Signal)
                .interface(DBUS_PROPERTIES_INTERFACE)
                .member("PropertiesChanged")
                .path(MPRIS_OBJECT_PATH)
                .build()?;
            let seeked_rule = MatchRule::builder()
                .msg_type(DbusMessageType::Signal)
                .interface(MPRIS_PLAYER_INTERFACE)
                .member("Seeked")
                .path(MPRIS_OBJECT_PATH)
                .build()?;
            let owner_rule = MatchRule::builder()
                .msg_type(DbusMessageType::Signal)
                .sender("org.freedesktop.DBus")
                .interface("org.freedesktop.DBus")
                .member("NameOwnerChanged")
                .build()?;

            let props_stream = MessageStream::for_match_rule(
                props_rule,
                &conn,
                NonZeroUsize::new(MPRIS_SIGNAL_QUEUE_CAPACITY),
            )
            .await?;
            let seeked_stream = MessageStream::for_match_rule(
                seeked_rule,
                &conn,
                NonZeroUsize::new(MPRIS_SIGNAL_QUEUE_CAPACITY),
            )
            .await?;
            let owner_stream = MessageStream::for_match_rule(
                owner_rule,
                &conn,
                NonZeroUsize::new(MPRIS_SIGNAL_QUEUE_CAPACITY),
            )
            .await?;

            let initial_names = dbus.list_names().await?;

            Ok::<_, zbus::Error>((
                conn,
                dbus,
                initial_names,
                props_stream,
                seeked_stream,
                owner_stream,
            ))
        })
        .await;

        let Ok(Ok((conn, dbus, initial_names, props_stream, seeked_stream, owner_stream))) = setup
        else {
            return Self {
                active: false,
                updates_rx,
                watcher_task: None,
            };
        };

        let watcher_task = tokio::spawn(run_mpris_watcher_loop(
            conn,
            dbus,
            initial_names.into_iter().map(|n| n.to_string()).collect(),
            props_stream,
            seeked_stream,
            owner_stream,
            debounce,
            updates_tx,
        ));

        Self {
            active: true,
            updates_rx,
            watcher_task: Some(watcher_task),
        }
    }

    /// Creates an inactive no-op watcher (useful when `share_now_playing == false` or in tests).
    pub fn inactive() -> Self {
        let (_tx, updates_rx) = mpsc::channel(1);
        Self {
            active: false,
            updates_rx,
            watcher_task: None,
        }
    }

    /// Returns `true` if the session D-Bus watcher connected and is actively listening.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Awaits the next debounced [`NowPlayingUpdate`], or returns `None` when stopped/inactive.
    pub async fn next_update(&mut self) -> Option<NowPlayingUpdate> {
        if !self.active {
            return None;
        }
        self.updates_rx.recv().await
    }

    /// Non-blocking poll for any queued [`NowPlayingUpdate`].
    pub fn try_recv(&mut self) -> Option<NowPlayingUpdate> {
        self.updates_rx.try_recv().ok()
    }

    /// Stops the background MPRIS2 watcher task.
    pub fn stop(mut self) {
        self.active = false;
        if let Some(task) = self.watcher_task.take() {
            task.abort();
        }
    }
}

impl Drop for MprisWatcher {
    fn drop(&mut self) {
        self.active = false;
        if let Some(task) = self.watcher_task.take() {
            task.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mpris_watcher_loop(
    conn: Connection,
    dbus: DBusProxy<'static>,
    initial_names: Vec<String>,
    mut props_stream: MessageStream,
    mut seeked_stream: MessageStream,
    mut owner_stream: MessageStream,
    debounce: Duration,
    updates_tx: mpsc::Sender<NowPlayingUpdate>,
) {
    let mut players: BTreeMap<String, PlayerSnapshot> = BTreeMap::new();
    let mut owner_to_bus: HashMap<String, String> = HashMap::new();
    let mut seq = 1u64;

    for name in initial_names
        .into_iter()
        .filter(|n| n.starts_with(MPRIS_BUS_PREFIX))
        .take(MAX_TRACKED_PLAYERS)
    {
        if let Ok(bus_name) = zbus::names::BusName::try_from(name.as_str()) {
            if let Ok(owner) = dbus.get_name_owner(bus_name).await {
                owner_to_bus.insert(owner.to_string(), name.clone());
            }
        }
        if let Some(snap) = fetch_player_snapshot(&conn, &name, seq).await {
            seq = seq.saturating_add(1);
            players.insert(name, snap);
        }
    }

    let mut cached_art_url: Option<String> = None;
    let mut cached_artwork_png: Option<Vec<u8>> = None;
    let mut last_emitted: Option<NowPlayingUpdate> = None;

    // Emit initial snapshot immediately if an active player already exists.
    if let Some(update) = build_active_update(
        &conn,
        &players,
        &mut cached_art_url,
        &mut cached_artwork_png,
    )
    .await
    {
        last_emitted = Some(update.clone());
        if updates_tx.send(update).await.is_err() {
            return;
        }
    }

    let mut dirty = false;
    let debounce_sleep = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(debounce_sleep);

    loop {
        tokio::select! {
            _ = updates_tx.closed() => break,
            () = &mut debounce_sleep, if dirty => {
                dirty = false;
                if let Some(update) = build_active_update(
                    &conn,
                    &players,
                    &mut cached_art_url,
                    &mut cached_artwork_png,
                ).await {
                    if last_emitted.as_ref() != Some(&update) {
                        last_emitted = Some(update.clone());
                        if updates_tx.send(update).await.is_err() {
                            break;
                        }
                    }
                } else if last_emitted.as_ref().is_some_and(|prev| prev.playing || !prev.title.is_empty()) {
                    let cleared = NowPlayingUpdate::default();
                    last_emitted = Some(cleared.clone());
                    if updates_tx.send(cleared).await.is_err() {
                        break;
                    }
                }
            }
            maybe_owner = owner_stream.next() => {
                let Some(Ok(msg)) = maybe_owner else {
                    break;
                };
                let Ok((name, old_owner, new_owner)) =
                    msg.body().deserialize::<(String, String, String)>()
                else {
                    continue;
                };
                if !name.starts_with(MPRIS_BUS_PREFIX) {
                    continue;
                }
                if !old_owner.is_empty() {
                    owner_to_bus.remove(&old_owner);
                }
                if new_owner.is_empty() {
                    if players.remove(&name).is_some() {
                        dirty = true;
                        debounce_sleep.as_mut().reset(tokio::time::Instant::now() + debounce);
                    }
                } else if players.len() < MAX_TRACKED_PLAYERS || players.contains_key(&name) {
                    owner_to_bus.insert(new_owner, name.clone());
                    if let Some(snap) = fetch_player_snapshot(&conn, &name, seq).await {
                        seq = seq.saturating_add(1);
                        players.insert(name, snap);
                        dirty = true;
                        debounce_sleep.as_mut().reset(tokio::time::Instant::now() + debounce);
                    }
                }
            }
            maybe_props = props_stream.next() => {
                let Some(Ok(msg)) = maybe_props else {
                    break;
                };
                let Some(sender) = msg.header().sender().map(|s| s.to_string()) else {
                    continue;
                };
                let Some(bus_name) = owner_to_bus.get(&sender).cloned() else {
                    continue;
                };
                let Ok((iface, changed_props, _invalidated)) = msg
                    .body()
                    .deserialize::<(String, HashMap<String, OwnedVariant>, Vec<String>)>()
                else {
                    continue;
                };
                if iface != MPRIS_PLAYER_INTERFACE {
                    continue;
                }
                let entry = players.entry(bus_name.clone()).or_insert_with(|| PlayerSnapshot {
                    bus_name,
                    ..PlayerSnapshot::default()
                });
                if apply_player_properties(entry, &changed_props, seq) {
                    seq = seq.saturating_add(1);
                    dirty = true;
                    debounce_sleep.as_mut().reset(tokio::time::Instant::now() + debounce);
                }
            }
            maybe_seeked = seeked_stream.next() => {
                let Some(Ok(msg)) = maybe_seeked else {
                    break;
                };
                let Some(sender) = msg.header().sender().map(|s| s.to_string()) else {
                    continue;
                };
                let Some(bus_name) = owner_to_bus.get(&sender) else {
                    continue;
                };
                let Ok(pos_us) = msg.body().deserialize::<i64>() else {
                    continue;
                };
                if let Some(entry) = players.get_mut(bus_name) {
                    entry.position_us = pos_us.max(0);
                    entry.last_updated_seq = seq;
                    seq = seq.saturating_add(1);
                    dirty = true;
                    debounce_sleep.as_mut().reset(tokio::time::Instant::now() + debounce);
                }
            }
        }
    }
}

async fn build_active_update(
    conn: &Connection,
    players: &BTreeMap<String, PlayerSnapshot>,
    cached_art_url: &mut Option<String>,
    cached_artwork_png: &mut Option<Vec<u8>>,
) -> Option<NowPlayingUpdate> {
    let selected = select_preferred_player(players)?;
    if selected.playback == PlaybackState::Stopped && !selected.has_metadata() {
        return None;
    }

    let fresh_pos = fetch_player_position_us(conn, &selected.bus_name)
        .await
        .unwrap_or(selected.position_us)
        .max(0);

    let artwork_png = match selected.art_url.as_deref() {
        None => {
            *cached_art_url = None;
            *cached_artwork_png = None;
            None
        }
        Some(url) if cached_art_url.as_deref() == Some(url) => cached_artwork_png.clone(),
        Some(url) => {
            let url_owned = url.to_string();
            let sanitized =
                tokio::task::spawn_blocking(move || sanitize_artwork_from_art_url(&url_owned))
                    .await
                    .ok()
                    .flatten();
            *cached_art_url = Some(url.to_string());
            *cached_artwork_png = sanitized.clone();
            sanitized
        }
    };

    Some(NowPlayingUpdate {
        title: selected.title.clone(),
        artist: selected.artist.clone(),
        album: selected.album.clone(),
        position_us: fresh_pos,
        length_us: selected.length_us.max(0),
        playing: selected.playback == PlaybackState::Playing,
        artwork_png,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "throwbeam_mpris_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    fn make_test_png(width: u32, height: u32, with_text_chunk: bool) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, width, height);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            if with_text_chunk {
                enc.add_text_chunk(
                    "Comment".to_string(),
                    "SECRET_EXIF_GPS_HOME_ALICE".to_string(),
                )
                .expect("add text chunk");
            }
            let mut writer = enc.write_header().expect("write header");
            let mut pixels = vec![0u8; (width as usize) * (height as usize) * 3];
            for y in 0..(height as usize) {
                for x in 0..(width as usize) {
                    let off = (y * (width as usize) + x) * 3;
                    pixels[off] = (x % 256) as u8;
                    pixels[off + 1] = (y % 256) as u8;
                    pixels[off + 2] = 0x80;
                }
            }
            writer.write_image_data(&pixels).expect("write image data");
            writer.finish().expect("finish png");
        }
        out
    }

    /// Minimal valid 1x1 baseline grayscale JPEG with an injected APP1 EXIF marker containing
    /// synthetic PII (`SECRET_EXIF_CAMERA_OWNER`) to verify JPEG decoding + EXIF stripping.
    fn make_test_jpeg_with_exif_comment() -> Vec<u8> {
        let exif_payload = b"Exif\0\0SECRET_EXIF_CAMERA_OWNER";
        let exif_len = (exif_payload.len() + 2) as u16;
        let mut jpg = Vec::new();
        // SOI
        jpg.extend_from_slice(&[0xFF, 0xD8]);
        // APP1 EXIF segment
        jpg.extend_from_slice(&[0xFF, 0xE1]);
        jpg.extend_from_slice(&exif_len.to_be_bytes());
        jpg.extend_from_slice(exif_payload);
        // DQT (table 0, 8-bit, all 1s)
        jpg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        jpg.extend_from_slice(&[1u8; 64]);
        // SOF0 (8-bit, 1x1, 1 component grayscale)
        jpg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
        ]);
        // DHT DC table 0: 1 code of length 1 -> symbol 0 (EOB/zero diff)
        jpg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        // DHT AC table 0: 1 code of length 1 -> symbol 0x00 (EOB)
        jpg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        // SOS (1 component, DC=0/AC=0) + compressed bits (0 = DC diff 0, 0 = AC EOB) + EOI
        jpg.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x00, 0xFF, 0xD9,
        ]);
        jpg
    }

    #[test]
    fn test_sanitize_mpris_text_strips_ansi_control_bidi_and_caps_256_chars() {
        let hostile =
            "\x1b[31mEvil\x1b[0m\u{202E}Track\u{2066}\x07\x00\t  Title \u{0085} \u{061C}Name\r\n";
        assert_eq!(sanitize_mpris_text(hostile), "EvilTrack Title Name");

        // Cap at 256 Unicode scalar values.
        let long_title = "🎵".repeat(300);
        let sanitized = sanitize_mpris_text(&long_title);
        assert_eq!(sanitized.chars().count(), MAX_MPRIS_TEXT_CHARS);
    }

    #[test]
    fn test_parse_safe_local_art_url_blocks_ssrf_and_traversal() {
        // Strictly reject remote/non-file schemes.
        for rejected in [
            "http://example.com/cover.jpg",
            "https://169.254.169.254/latest/meta-data/",
            "https://192.168.1.1/admin",
            "data:image/png;base64,iVBORw0KGgo=",
            "ftp://files.local/art.png",
            "smb://nas/share/art.png",
            "/home/alice/art.png",
            "file://192.168.1.50/share/art.png",
            "file://evil.example/art.png",
            "file:///home/alice/../etc/passwd",
            "file:///home/alice/%2e%2e/secret.png",
            "file:///home/alice/cover%00.png",
            "file:///home/alice/bad%ZZ.png",
            "file:///home/alice/trunc%2",
            "file:///proc/self/environ",
            "file:///sys/class/net/lo/address",
            "file:///dev/zero",
            "file://relative/path.png",
        ] {
            assert_eq!(
                parse_safe_local_art_url(rejected),
                None,
                "artUrl '{rejected}' MUST be rejected"
            );
        }

        // Valid local file:// URIs with percent-encoded spaces/symbols are accepted.
        assert_eq!(
            parse_safe_local_art_url("file:///tmp/Album%20Cover%20%231.png"),
            Some(PathBuf::from("/tmp/Album Cover #1.png"))
        );
        assert_eq!(
            parse_safe_local_art_url("FILE://localhost/var/cache/art.jpg?v=2"),
            Some(PathBuf::from("/var/cache/art.jpg"))
        );
    }

    #[test]
    fn test_artwork_sanitizer_resizes_strips_metadata_decodes_jpeg_and_defeats_bombs() {
        // 1. 800x600 PNG with embedded tEXt metadata -> resized cleanly to 512x384, metadata stripped!
        let large_png = make_test_png(800, 600, true);
        assert!(
            large_png
                .windows(b"SECRET_EXIF_GPS_HOME_ALICE".len())
                .any(|w| w == b"SECRET_EXIF_GPS_HOME_ALICE"),
            "fixture must include metadata chunk"
        );

        let sanitized = sanitize_artwork_bytes(&large_png).expect("sanitize 800x600 png");
        assert!(sanitized.starts_with(&PNG_MAGIC));
        assert!(
            !sanitized
                .windows(b"SECRET_EXIF_GPS_HOME_ALICE".len())
                .any(|w| w == b"SECRET_EXIF_GPS_HOME_ALICE"),
            "re-encoded PNG must strip all text/EXIF metadata"
        );

        let decoder = png::Decoder::new(Cursor::new(&sanitized));
        let reader = decoder.read_info().expect("read sanitized png header");
        assert_eq!(reader.info().width, 512);
        assert_eq!(reader.info().height, 384);

        // 2. JPEG with EXIF APP1 payload -> decoded via zune-jpeg and re-encoded as clean PNG with zero EXIF.
        let exif_jpeg = make_test_jpeg_with_exif_comment();
        assert!(exif_jpeg
            .windows(b"SECRET_EXIF_CAMERA_OWNER".len())
            .any(|w| w == b"SECRET_EXIF_CAMERA_OWNER"));
        let sanitized_jpg = sanitize_artwork_bytes(&exif_jpeg).expect("sanitize 1x1 exif jpeg");
        assert!(sanitized_jpg.starts_with(&PNG_MAGIC));
        assert!(
            !sanitized_jpg
                .windows(b"SECRET_EXIF_CAMERA_OWNER".len())
                .any(|w| w == b"SECRET_EXIF_CAMERA_OWNER"),
            "re-encoded PNG must strip JPEG EXIF segment"
        );

        // 3. Decompression bomb: 1200x1200 PNG (> 1024x1024 cap) MUST be rejected before allocation.
        let bomb_png = make_test_png(1200, 1200, false);
        assert_eq!(
            sanitize_artwork_bytes(&bomb_png),
            None,
            "dimensions > 1024x1024 must be rejected"
        );

        // 3b. Synthetic 10000x10000 IHDR bomb with valid PNG CRC32 (crafted in < 100 bytes)
        //     MUST pass read_info() and be rejected by validate_decode_dimensions BEFORE allocation.
        let mut fake_bomb = make_test_png(4, 4, false);
        fake_bomb[16..20].copy_from_slice(&10_000u32.to_be_bytes());
        fake_bomb[20..24].copy_from_slice(&10_000u32.to_be_bytes());
        let mut crc: u32 = 0xFFFF_FFFF;
        for &byte in &fake_bomb[12..29] {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        fake_bomb[29..33].copy_from_slice(&(!crc).to_be_bytes());
        // Confirm the forged IHDR itself parses cleanly so we prove our dimension gate rejects it.
        let bomb_reader = png::Decoder::new(Cursor::new(&fake_bomb))
            .read_info()
            .expect("forged 10000x10000 IHDR has valid CRC");
        assert_eq!(bomb_reader.info().width, 10_000);
        assert_eq!(bomb_reader.info().height, 10_000);
        assert_eq!(
            sanitize_artwork_bytes(&fake_bomb),
            None,
            "10000x10000 decompression bomb header must be rejected before pixel allocation"
        );

        // 4. Raw oversized payload (> 2 MiB) MUST be rejected immediately.
        let oversized = vec![0x89u8; MAX_ARTWORK_RAW_BYTES + 1];
        assert_eq!(sanitize_artwork_bytes(&oversized), None);

        // 5. Non-PNG/JPEG garbage (e.g. SVG/HTML/ELF) MUST be rejected.
        assert_eq!(sanitize_artwork_bytes(b"<svg xmlns='x'/>"), None);
    }

    #[test]
    fn test_artwork_local_file_rejects_symlinks_and_accepts_regular_png() {
        let dir = temp_dir("artwork_fs");
        let real_png = dir.join("cover.png");
        fs::write(&real_png, make_test_png(64, 64, true)).expect("write cover png");

        let link_png = dir.join("cover_link.png");
        symlink(&real_png, &link_png).expect("create symlink");

        let real_url = format!("file://{}", real_png.display());
        let link_url = format!("file://{}", link_png.display());

        let ok = sanitize_artwork_from_art_url(&real_url).expect("regular local png accepted");
        assert!(ok.starts_with(&PNG_MAGIC));

        assert_eq!(
            sanitize_artwork_from_art_url(&link_url),
            None,
            "symlink cover art MUST be rejected"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_select_preferred_player_prefers_playing_over_paused() {
        let mut players = BTreeMap::new();
        players.insert(
            "org.mpris.MediaPlayer2.vlc".to_string(),
            PlayerSnapshot {
                bus_name: "org.mpris.MediaPlayer2.vlc".to_string(),
                playback: PlaybackState::Paused,
                title: "Paused Movie".to_string(),
                last_updated_seq: 10,
                ..PlayerSnapshot::default()
            },
        );
        players.insert(
            "org.mpris.MediaPlayer2.spotify".to_string(),
            PlayerSnapshot {
                bus_name: "org.mpris.MediaPlayer2.spotify".to_string(),
                playback: PlaybackState::Playing,
                title: "Active Song".to_string(),
                last_updated_seq: 5,
                ..PlayerSnapshot::default()
            },
        );

        let chosen = select_preferred_player(&players).expect("selected player");
        assert_eq!(chosen.bus_name, "org.mpris.MediaPlayer2.spotify");
        assert_eq!(chosen.title, "Active Song");

        // When Spotify pauses, the more recently updated paused player (VLC) wins.
        if let Some(sp) = players.get_mut("org.mpris.MediaPlayer2.spotify") {
            sp.playback = PlaybackState::Paused;
        }
        let chosen_paused = select_preferred_player(&players).expect("selected paused");
        assert_eq!(chosen_paused.bus_name, "org.mpris.MediaPlayer2.vlc");
    }

    #[test]
    fn test_apply_player_properties_parses_dbus_variants_and_sanitizes_metadata() {
        let mut meta_map: HashMap<String, OwnedVariant> = HashMap::new();
        meta_map.insert(
            "xesam:title".to_string(),
            OwnedVariant::from(zbus::Str::from("\x1b[32mMidnight\x1b[0m \u{202E}Drive")),
        );
        meta_map.insert(
            "xesam:artist".to_string(),
            OwnedVariant::try_from(Variant::from(vec!["Artist One", "Artist Two"]))
                .expect("artist array variant"),
        );
        meta_map.insert(
            "xesam:album".to_string(),
            OwnedVariant::from(zbus::Str::from("  Neon\tNights  ")),
        );
        meta_map.insert(
            "mpris:length".to_string(),
            OwnedVariant::from(240_000_000i64),
        );
        meta_map.insert(
            "mpris:artUrl".to_string(),
            OwnedVariant::from(zbus::Str::from("https://evil.example/track.png")),
        );

        let mut props: HashMap<String, OwnedVariant> = HashMap::new();
        props.insert(
            "PlaybackStatus".to_string(),
            OwnedVariant::from(zbus::Str::from("Playing")),
        );
        props.insert("Position".to_string(), OwnedVariant::from(45_000_000i64));
        props.insert("Metadata".to_string(), OwnedVariant::from(meta_map));

        let mut snap = PlayerSnapshot {
            bus_name: "org.mpris.MediaPlayer2.test".to_string(),
            ..PlayerSnapshot::default()
        };
        assert!(apply_player_properties(&mut snap, &props, 7));
        assert_eq!(snap.playback, PlaybackState::Playing);
        assert_eq!(snap.title, "Midnight Drive");
        assert_eq!(snap.artist, "Artist One, Artist Two");
        assert_eq!(snap.album, "Neon Nights");
        assert_eq!(snap.position_us, 45_000_000);
        assert_eq!(snap.length_us, 240_000_000);
        assert_eq!(
            snap.art_url.as_deref(),
            Some("https://evil.example/track.png")
        );
        // Remote https:// artUrl is strictly rejected by the sanitizer.
        assert_eq!(
            sanitize_artwork_from_art_url(snap.art_url.as_deref().unwrap_or("")),
            None
        );
    }

    #[tokio::test]
    async fn test_inactive_watcher_and_doctor_probe_degrade_cleanly() {
        let mut watcher = MprisWatcher::inactive();
        assert!(!watcher.is_active());
        assert_eq!(watcher.try_recv(), None);
        assert_eq!(watcher.next_update().await, None);
        watcher.stop();

        let diag = probe_mpris_diagnostics().await;
        assert!(!diag.artwork_policy.is_empty());
        assert!(!diag.detail.is_empty());
    }
}
