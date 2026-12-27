// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! AirPlay 2 realtime audio (`streamType = 96`): ALAC verbatim/LPCM framing, ChaCha20-Poly1305 AEAD,
//! RFC 2198 RED redundancy, and NACK retransmission ring buffer.

use std::collections::VecDeque;
use std::f64::consts::TAU;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::CoreError;
use crate::traits::{AudioFormat, AudioFrame};

/// Legacy AirPlay 2 realtime audio sample rate (`44,100 Hz`).
pub const ALAC_SAMPLE_RATE: u32 = 44_100;
/// Alias for [`ALAC_SAMPLE_RATE`] (`44,100 Hz`).
pub const AUDIO_SAMPLE_RATE: u32 = ALAC_SAMPLE_RATE;
/// Native PipeWire / AirPlay 2 high-rate lossless realtime audio sample rate (`48,000 Hz`).
pub const AUDIO_SAMPLE_RATE_48K: u32 = 48_000;
/// AirPlay 2 realtime audio channel count (`2` = stereo).
pub const ALAC_CHANNELS: u8 = 2;
/// Samples per channel in each AirPlay 2 realtime audio frame (`352`).
pub const ALAC_SAMPLES_PER_FRAME: u32 = 352;
/// Alias for [`ALAC_SAMPLES_PER_FRAME`] (`352`).
pub const ALAC_FRAME_SAMPLES: u32 = ALAC_SAMPLES_PER_FRAME;
/// Byte length of one raw 16-bit stereo PCM frame (`352 * 2 * 2 = 1408`).
pub const RAW_PCM_FRAME_BYTES: usize = 1408;
/// Alias for [`RAW_PCM_FRAME_BYTES`] (`1408`).
pub const ALAC_PCM_FRAME_BYTES: usize = RAW_PCM_FRAME_BYTES;
/// Exact byte length of one Apple ALAC 23-bit uncompressed escape frame (`1416`).
pub const ALAC_APPLE_VERBATIM_BYTES: usize = 1416;
/// Capacity in packets of the audio NACK retransmission ring buffer (`512`).
pub const RTP_HISTORY_CAPACITY: usize = 512;

/// `AirPlayAudioFormat` bitmask: `PCM_44KHz_16Bit_Stereo` (`1 << 11` = `0x0000_0800`, `ct = 1`).
pub const AIRPLAY_AUDIO_FORMAT_PCM_44KHZ_16BIT_STEREO: u64 = 1 << 11;
/// `AirPlayAudioFormat` bitmask: `PCM_48KHz_16Bit_Stereo` (`1 << 15` = `0x0000_8000`, `ct = 1`).
pub const AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO: u64 = 1 << 15;
/// `AirPlayAudioFormat` bitmask: `ALAC_44KHz_16Bit_Stereo` (`1 << 18` = `0x0004_0000`, `ct = 2`).
pub const AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO: u64 = 1 << 18;
/// `AirPlayAudioFormat` bitmask: `ALAC_44KHz_24Bit_Stereo` (`1 << 19` = `0x0008_0000`, `ct = 2`).
pub const AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_24BIT_STEREO: u64 = 1 << 19;
/// `AirPlayAudioFormat` bitmask: `ALAC_48KHz_16Bit_Stereo` (`1 << 20` = `0x0010_0000`, `ct = 2`).
pub const AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO: u64 = 1 << 20;
/// `AirPlayAudioFormat` bitmask: `ALAC_48KHz_24Bit_Stereo` (`1 << 21` = `0x0020_0000`, `ct = 2`).
pub const AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_24BIT_STEREO: u64 = 1 << 21;

/// Computes the exact nanosecond duration of one `352`-sample AirPlay 2 realtime audio frame
/// (`7,333,333 ns` at `48,000 Hz`; `7,981,859 ns` at `44,100 Hz`).
#[inline]
pub const fn audio_frame_duration_ns(sample_rate: u32) -> u64 {
    let sr = if sample_rate == 0 {
        ALAC_SAMPLE_RATE
    } else {
        sample_rate
    };
    ((ALAC_SAMPLES_PER_FRAME as u64) * 1_000_000_000) / (sr as u64)
}

/// Lossless AirPlay 2 `streamType = 96` realtime audio wire format negotiated during Phase 2 `SETUP`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RealtimeAudioFormat {
    /// `ALAC_48KHz_16Bit_Stereo` (`0x100000`, `ct = 2`, `sr = 48000`, `spf = 352`, `1416B` verbatim).
    Alac48kHz16BitStereo,
    /// `PCM_48KHz_16Bit_Stereo` (`0x8000`, `ct = 1`, `sr = 48000`, `spf = 352`, `1408B` RFC 3551 `L16` S16BE).
    Pcm48kHz16BitStereo,
    /// `ALAC_44KHz_16Bit_Stereo` (`0x40000`, `ct = 2`, `sr = 44100`, `spf = 352`, `1416B` verbatim).
    #[default]
    Alac44kHz16BitStereo,
}

impl RealtimeAudioFormat {
    #[inline]
    pub const fn sample_rate(self) -> u32 {
        match self {
            Self::Alac48kHz16BitStereo | Self::Pcm48kHz16BitStereo => AUDIO_SAMPLE_RATE_48K,
            Self::Alac44kHz16BitStereo => ALAC_SAMPLE_RATE,
        }
    }

    #[inline]
    pub const fn compression_type(self) -> u8 {
        match self {
            Self::Alac48kHz16BitStereo | Self::Alac44kHz16BitStereo => 2,
            Self::Pcm48kHz16BitStereo => 1,
        }
    }

    #[inline]
    pub const fn audio_format_mask(self) -> u64 {
        match self {
            Self::Alac48kHz16BitStereo => AIRPLAY_AUDIO_FORMAT_ALAC_48KHZ_16BIT_STEREO,
            Self::Pcm48kHz16BitStereo => AIRPLAY_AUDIO_FORMAT_PCM_48KHZ_16BIT_STEREO,
            Self::Alac44kHz16BitStereo => AIRPLAY_AUDIO_FORMAT_ALAC_44KHZ_16BIT_STEREO,
        }
    }

    #[inline]
    pub const fn samples_per_frame(self) -> u32 {
        ALAC_SAMPLES_PER_FRAME
    }

    #[inline]
    pub const fn initial_rtp_timestamp(self) -> u32 {
        self.sample_rate()
    }

    /// Exact `100.0 ms` low-latency playout cushion in samples (`4,800` at `48 kHz`; `4,410` at `44.1 kHz`).
    #[inline]
    pub const fn playout_lead_samples(self) -> u32 {
        self.sample_rate() / 10
    }

    /// Feature 59 `latencyMax` (`850 ms` = `40,800` samples at `48 kHz`; `37,485` samples at `44.1 kHz`).
    #[inline]
    pub const fn latency_max_feature59(self) -> u32 {
        match self {
            Self::Alac48kHz16BitStereo | Self::Pcm48kHz16BitStereo => 40_800,
            Self::Alac44kHz16BitStereo => 37_485,
        }
    }

    /// Legacy `latencyMin` (`250 ms` = `12,000` samples at `48 kHz`; `11,025` samples at `44.1 kHz`).
    #[inline]
    pub const fn latency_min_legacy(self) -> u32 {
        self.sample_rate() / 4
    }

    /// Legacy `latencyMax` (`2000 ms` = `96,000` samples at `48 kHz`; `88,200` samples at `44.1 kHz`).
    #[inline]
    pub const fn latency_max_legacy(self) -> u32 {
        self.sample_rate() * 2
    }

    #[inline]
    pub const fn frame_duration_ns(self) -> u64 {
        audio_frame_duration_ns(self.sample_rate())
    }

    /// Concise single-line human-readable badge for ThrowBeam Studio & CLI logs.
    #[inline]
    pub const fn label(self, apply_tv_boost: bool) -> &'static str {
        match (self, apply_tv_boost) {
            (Self::Alac48kHz16BitStereo, false) => "48 kHz · 16-bit ALAC (0 dB)",
            (Self::Alac48kHz16BitStereo, true) => "48 kHz · 16-bit ALAC (+4.5 dB)",
            (Self::Pcm48kHz16BitStereo, false) => "48 kHz · 16-bit LPCM (0 dB)",
            (Self::Pcm48kHz16BitStereo, true) => "48 kHz · 16-bit LPCM (+4.5 dB)",
            (Self::Alac44kHz16BitStereo, false) => "44.1 kHz · 16-bit ALAC (0 dB)",
            (Self::Alac44kHz16BitStereo, true) => "44.1 kHz · 16-bit ALAC (+4.5 dB)",
        }
    }
}

/// Initial RTP sequence number (`1`, matching `ForceZeroSSRC` Apple TV defaults).
pub const INITIAL_RTP_SEQ: u16 = 1;
/// Initial RTP timestamp (`44,100`, matching `ForceZeroSSRC` Apple TV defaults).
pub const INITIAL_RTP_TIMESTAMP: u32 = 44_100;
/// RTP version (`2`).
pub const RTP_VERSION: u8 = 2;
/// Fixed RTP header length in bytes (`12`).
pub const RTP_HEADER_LEN: usize = 12;
/// Maximum UDP audio datagram payload budget to stay below 1500B Ethernet MTU (`1472`).
pub const MAX_AUDIO_UDP_MTU: usize = 1472;
/// Maximum plaintext budget inside an encrypted RFC 2198 RED packet (`1472 - 12 - 16 - 8 = 1436`).
pub const MAX_RED_PLAIN_PAYLOAD_BYTES: usize = MAX_AUDIO_UDP_MTU - RTP_HEADER_LEN - 16 - 8;

/// RTP payload type for single-frame encrypted AirPlay 2 audio (`96` / `0x60`).
pub const RTP_PAYLOAD_TYPE_AUDIO: u8 = 96;
/// RTP payload type for RFC 2198 redundant AirPlay 2 audio (`97` / `0x61`).
pub const RTP_PAYLOAD_TYPE_AUDIO_RED: u8 = 97;
/// RTCP/RTPFB payload type for RFC 4585 Generic NACK (`0xCD` / `205`).
pub const RTP_PAYLOAD_TYPE_RFC4585_NACK: u8 = 0xCD;
/// AirPlay 2 audio control NACK request payload type (`0xD5` / `213`).
pub const RTP_PAYLOAD_TYPE_NACK: u8 = 0xD5;
/// AirPlay 2 audio control NACK retransmit response payload type (`0xD6` / `214`).
pub const RTP_PAYLOAD_TYPE_RESEND: u8 = 0xD6;

const AEAD_TAG_LEN: usize = 16;
const NONCE_TRAILER_LEN: usize = 8;
const MAX_RED_REDUNDANT_FRAMES: usize = 2;
/// Maximum unique audio packets retransmitted in response to a single `0xD5` or RFC 4585 `0xCD`
/// NACK datagram (bounding per-packet amplification).
pub const MAX_NACK_RETRANSMITS_PER_DATAGRAM: usize = 32;
/// Maximum audio retransmissions emitted per second across all incoming NACK datagrams.
pub const MAX_NACK_RETRANSMITS_PER_SEC: u32 = 256;
const MAX_NACK_RANGE_COUNT: u16 = MAX_NACK_RETRANSMITS_PER_DATAGRAM as u16;
const MAX_RFC4585_FCI_BLOCKS: usize = 32;

#[inline]
fn gain_sample_s16(sample: i16) -> i16 {
    if sample == 0 {
        return 0;
    }
    let s = sample as i32;
    let sign = if s < 0 { -1 } else { 1 };
    let mut boosted = (s.abs() * 168) / 100;
    if boosted > 25_000 {
        let excess = boosted - 25_000;
        boosted = 25_000 + (excess * 7_700) / (excess + 7_700);
    }
    (sign * boosted.min(32_767)) as i16
}

/// Applies `+4.5 dB` (`168/100`) TV loudness makeup gain with a hyperbolic soft-knee limiter
/// above `25000` (`headroom = 7700`, asymptote `32700`, clamped to `32767`) to 16-bit LE PCM.
///
/// All sample arithmetic promotes to `i32` before `.abs()` so `i16::MIN` (`-32768`) never
/// overflows or panics.
pub fn apply_tv_loudness_gain(pcm: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; pcm.len()];
    let (pairs_in, rem_in) = pcm.as_chunks::<2>();
    let (pairs_out, rem_out) = out.as_chunks_mut::<2>();
    for (src, dst) in pairs_in.iter().zip(pairs_out.iter_mut()) {
        let sample = i16::from_le_bytes(*src);
        if sample != 0 {
            *dst = gain_sample_s16(sample).to_le_bytes();
        }
    }
    if let (Some(&b), Some(d)) = (rem_in.first(), rem_out.first_mut()) {
        *d = b;
    }
    out
}

/// Fuses optional `+4.5 dB` TV loudness makeup gain with word-batched 23-bit MSB-first Apple ALAC
/// uncompressed escape packing directly into `out` (`1416` bytes) with zero heap allocations.
#[inline]
pub(crate) fn encode_alac_apple_verbatim_slice(
    pcm: &[u8],
    apply_gain: bool,
    out: &mut [u8],
) -> Result<(), CoreError> {
    if pcm.len() != RAW_PCM_FRAME_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "Apple ALAC verbatim frame requires {RAW_PCM_FRAME_BYTES} PCM bytes, got {}",
            pcm.len()
        )));
    }
    if out.len() != ALAC_APPLE_VERBATIM_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "Apple ALAC verbatim output buffer must be {ALAC_APPLE_VERBATIM_BYTES} bytes, got {}",
            out.len()
        )));
    }

    // 23-bit ALAC escape header (`ID_CPE=1, tag=0, unused=0, hasSize=1, extraByteShift=0,
    // isNotCompressed=1`) + 32-bit `ALAC_SAMPLES_PER_FRAME = 352` (`0x0000_0160`) = 55 bits:
    // Bytes [0..6] = [0x20, 0x00, 0x12, 0x00, 0x00, 0x02], plus 7-bit carry `0x60 << 1 = 0xC0`.
    out[0] = 0x20;
    out[1] = 0x00;
    out[2] = 0x12;
    out[3] = 0x00;
    out[4] = 0x00;
    out[5] = 0x02;

    let mut carry_hi: u8 = 0xC0;
    let src_frames = pcm.as_chunks::<4>().0;
    let dst_words = out[6..1414].as_chunks_mut::<4>().0;

    if apply_gain {
        for (src_frame, dst_word) in src_frames.iter().zip(dst_words.iter_mut()) {
            let l_in = i16::from_le_bytes([src_frame[0], src_frame[1]]);
            let r_in = i16::from_le_bytes([src_frame[2], src_frame[3]]);
            let left = gain_sample_s16(l_in) as u16;
            let right = gain_sample_s16(r_in) as u16;
            let pair: u32 = ((left as u32) << 16) | (right as u32);
            let word: u32 = ((carry_hi as u32) << 24) | (pair >> 7);
            *dst_word = word.to_be_bytes();
            carry_hi = (pair as u8) << 1;
        }
    } else {
        for (src_frame, dst_word) in src_frames.iter().zip(dst_words.iter_mut()) {
            let left = u16::from_le_bytes([src_frame[0], src_frame[1]]);
            let right = u16::from_le_bytes([src_frame[2], src_frame[3]]);
            let pair: u32 = ((left as u32) << 16) | (right as u32);
            let word: u32 = ((carry_hi as u32) << 24) | (pair >> 7);
            *dst_word = word.to_be_bytes();
            carry_hi = (pair as u8) << 1;
        }
    }

    // Append 3-bit `ID_END = 0b111` after bit 11,319 -> total 11,322 bits (1415B + 2 bits).
    out[1414] = carry_hi | 0x01;
    out[1415] = 0xC0;
    Ok(())
}

/// Encodes one `1408`-byte (`352` stereo 16-bit LE samples) PCM frame into an exact `1416`-byte
/// Apple ALAC 23-bit uncompressed escape frame (`44.1 kHz` or `48 kHz` sample-rate agnostic).
pub fn encode_alac_apple_verbatim(pcm: &[u8], apply_gain: bool) -> Result<Vec<u8>, CoreError> {
    let mut out = vec![0u8; ALAC_APPLE_VERBATIM_BYTES];
    encode_alac_apple_verbatim_slice(pcm, apply_gain, &mut out)?;
    Ok(out)
}

/// Decodes a `1416`-byte Apple ALAC 23-bit uncompressed escape frame back into an exact
/// `1408`-byte (`352` stereo 16-bit LE samples) PCM buffer.
pub fn decode_alac_apple_verbatim(alac: &[u8]) -> Result<Vec<u8>, CoreError> {
    if alac.len() != ALAC_APPLE_VERBATIM_BYTES {
        return Err(CoreError::ProtocolParse(format!(
            "Apple ALAC verbatim frame must be {ALAC_APPLE_VERBATIM_BYTES} bytes, got {}",
            alac.len()
        )));
    }
    if alac[..6] != [0x20, 0x00, 0x12, 0x00, 0x00, 0x02]
        || (alac[6] & 0xFE) != 0xC0
        || (alac[1414] & 0x01) != 0x01
        || (alac[1415] & 0xC0) != 0xC0
    {
        return Err(CoreError::ProtocolParse(
            "invalid Apple ALAC 23-bit verbatim frame header or trailer".to_string(),
        ));
    }

    let mut out = vec![0u8; RAW_PCM_FRAME_BYTES];
    let dst_frames = out.as_chunks_mut::<4>().0;
    for (i, dst_frame) in dst_frames.iter_mut().enumerate() {
        let off = 6 + i * 4;
        let w = u32::from_be_bytes([alac[off], alac[off + 1], alac[off + 2], alac[off + 3]]);
        let next_b = alac[off + 4];
        let pair = ((w & 0x01FF_FFFF) << 7) | u32::from(next_b >> 1);
        let left = (pair >> 16) as u16;
        let right = (pair & 0xFFFF) as u16;
        let l_le = left.to_le_bytes();
        let r_le = right.to_le_bytes();
        dst_frame[0] = l_le[0];
        dst_frame[1] = l_le[1];
        dst_frame[2] = r_le[0];
        dst_frame[3] = r_le[1];
    }
    Ok(out)
}

/// Encodes one `1408`-byte (`352` stereo 16-bit LE samples) PCM frame into RFC 3551 `L16`
/// signed 16-bit Big-Endian stereo LPCM (`ct = 1`, `1408` bytes) with zero heap allocations.
#[inline]
pub(crate) fn encode_lpcm_s16be_slice(
    pcm: &[u8],
    apply_gain: bool,
    out: &mut [u8],
) -> Result<(), CoreError> {
    if pcm.len() != RAW_PCM_FRAME_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "ThrowBeam LPCM frame requires {RAW_PCM_FRAME_BYTES} PCM bytes, got {}",
            pcm.len()
        )));
    }
    if out.len() != RAW_PCM_FRAME_BYTES {
        return Err(CoreError::InvalidArgument(format!(
            "ThrowBeam LPCM output buffer must be {RAW_PCM_FRAME_BYTES} bytes, got {}",
            out.len()
        )));
    }

    let src_samples = pcm.as_chunks::<2>().0;
    let dst_samples = out.as_chunks_mut::<2>().0;
    if apply_gain {
        for (src, dst) in src_samples.iter().zip(dst_samples.iter_mut()) {
            let s = gain_sample_s16(i16::from_le_bytes(*src));
            *dst = s.to_be_bytes();
        }
    } else {
        for (src, dst) in src_samples.iter().zip(dst_samples.iter_mut()) {
            *dst = [src[1], src[0]];
        }
    }
    Ok(())
}

/// Encodes one `1408`-byte `PcmS16Le` frame into RFC 3551 `L16` Big-Endian stereo LPCM (`1408` bytes).
pub fn encode_lpcm_s16be(pcm: &[u8], apply_gain: bool) -> Result<Vec<u8>, CoreError> {
    let mut out = vec![0u8; RAW_PCM_FRAME_BYTES];
    encode_lpcm_s16be_slice(pcm, apply_gain, &mut out)?;
    Ok(out)
}

/// Decodes a `1408`-byte RFC 3551 `L16` Big-Endian stereo LPCM frame back into `PcmS16Le`.
pub fn decode_lpcm_s16be(lpcm_be: &[u8]) -> Result<Vec<u8>, CoreError> {
    if lpcm_be.len() != RAW_PCM_FRAME_BYTES {
        return Err(CoreError::ProtocolParse(format!(
            "ThrowBeam LPCM frame must be {RAW_PCM_FRAME_BYTES} bytes, got {}",
            lpcm_be.len()
        )));
    }
    let mut out = vec![0u8; RAW_PCM_FRAME_BYTES];
    let src_samples = lpcm_be.as_chunks::<2>().0;
    let dst_samples = out.as_chunks_mut::<2>().0;
    for (src, dst) in src_samples.iter().zip(dst_samples.iter_mut()) {
        *dst = [src[1], src[0]];
    }
    Ok(out)
}

/// Decoded 12-byte RTP header for AirPlay 2 audio packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub payload_type: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
}

impl RtpHeader {
    /// Packs the RTP header into 12 Big-Endian wire bytes (`V=2`, `P=0`, `X=0`, `CC=0`, `M=0`).
    pub fn pack(&self) -> [u8; RTP_HEADER_LEN] {
        let mut hdr = [0u8; RTP_HEADER_LEN];
        hdr[0] = RTP_VERSION << 6;
        hdr[1] = self.payload_type & 0x7F;
        hdr[2..4].copy_from_slice(&self.seq.to_be_bytes());
        hdr[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        hdr[8..12].copy_from_slice(&self.ssrc.to_be_bytes());
        hdr
    }

    /// Unpacks a 12-byte RTP header from a wire datagram.
    pub fn unpack(data: &[u8]) -> Result<Self, CoreError> {
        if data.len() < RTP_HEADER_LEN {
            return Err(CoreError::ProtocolParse(format!(
                "RTP audio packet too short: {} bytes (minimum {RTP_HEADER_LEN})",
                data.len()
            )));
        }
        let version = data[0] >> 6;
        if version != RTP_VERSION {
            return Err(CoreError::ProtocolParse(format!(
                "unexpected RTP version {version} (expected {RTP_VERSION})"
            )));
        }
        Ok(Self {
            payload_type: data[1] & 0x7F,
            seq: u16::from_be_bytes([data[2], data[3]]),
            timestamp: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
            ssrc: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
        })
    }
}

/// One redundant block header inside an RFC 2198 clear prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedBlockHeader {
    pub payload_type: u8,
    pub timestamp_offset: u16,
    pub length: usize,
}

/// Parses the clear RFC 2198 RED header prefix starting immediately after the 12-byte RTP header.
///
/// Returns `(redundant_blocks, total_prefix_bytes)`.
pub fn parse_red_prefix(
    data_after_rtp_hdr: &[u8],
) -> Result<(Vec<RedBlockHeader>, usize), CoreError> {
    let mut blocks = Vec::new();
    let mut idx = 0usize;
    loop {
        if idx >= data_after_rtp_hdr.len() {
            return Err(CoreError::ProtocolParse(
                "truncated RFC 2198 RED clear prefix".to_string(),
            ));
        }
        let b0 = data_after_rtp_hdr[idx];
        if (b0 & 0x80) != 0 {
            if idx + 4 > data_after_rtp_hdr.len() {
                return Err(CoreError::ProtocolParse(
                    "truncated RFC 2198 RED redundant block header".to_string(),
                ));
            }
            let b1 = data_after_rtp_hdr[idx + 1];
            let b2 = data_after_rtp_hdr[idx + 2];
            let b3 = data_after_rtp_hdr[idx + 3];
            blocks.push(RedBlockHeader {
                payload_type: b0 & 0x7F,
                timestamp_offset: ((b1 as u16) << 6) | ((b2 as u16) >> 2),
                length: (((b2 & 0x03) as usize) << 8) | (b3 as usize),
            });
            idx += 4;
        } else {
            idx += 1;
            break;
        }
    }
    Ok((blocks, idx))
}

/// Decrypts an AirPlay 2 `ChaCha20-Poly1305` encrypted audio RTP packet (`PT = 97` RED or
/// `PT = 96` single-frame) using the 32-byte `shk` `audio_key`.
pub fn decrypt_audio_packet(
    wire_packet: &[u8],
    audio_key: &[u8; 32],
) -> Result<(RtpHeader, Vec<u8>), CoreError> {
    let hdr = RtpHeader::unpack(wire_packet)?;
    let mut ct_start = RTP_HEADER_LEN;

    if hdr.payload_type == RTP_PAYLOAD_TYPE_AUDIO_RED {
        let (_, prefix_len) = parse_red_prefix(&wire_packet[RTP_HEADER_LEN..])?;
        ct_start += prefix_len;
    }

    if wire_packet.len() < ct_start + AEAD_TAG_LEN + NONCE_TRAILER_LEN {
        return Err(CoreError::ProtocolParse(format!(
            "encrypted audio packet too short: {} bytes (need at least {})",
            wire_packet.len(),
            ct_start + AEAD_TAG_LEN + NONCE_TRAILER_LEN
        )));
    }

    let trailer_start = wire_packet.len() - NONCE_TRAILER_LEN;
    let ct_and_tag = &wire_packet[ct_start..trailer_start];
    let trailer = &wire_packet[trailer_start..];

    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(trailer);
    let aad = &wire_packet[4..12];

    let aead = ChaCha20Poly1305::new(Key::from_slice(audio_key));
    let plaintext = aead
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ct_and_tag,
                aad,
            },
        )
        .map_err(|e| {
            CoreError::Crypto(format!("audio ChaCha20-Poly1305 decryption failed: {e}"))
        })?;

    Ok((hdr, plaintext))
}

/// Packs a 16-byte Big-Endian RFC 4585 Generic NACK (`PT = 0xCD`, `FMT = 1`) RTCP feedback packet.
pub fn pack_rfc4585_nack(sender_ssrc: u32, media_ssrc: u32, pid: u16, blp: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = 0x81; // V=2, P=0, FMT=1 (Generic NACK)
    pkt[1] = RTP_PAYLOAD_TYPE_RFC4585_NACK;
    pkt[2..4].copy_from_slice(&3u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&sender_ssrc.to_be_bytes());
    pkt[8..12].copy_from_slice(&media_ssrc.to_be_bytes());
    pkt[12..14].copy_from_slice(&pid.to_be_bytes());
    pkt[14..16].copy_from_slice(&blp.to_be_bytes());
    pkt
}

#[derive(Debug, Clone)]
struct StoredRtpPacket {
    seq: u16,
    timestamp: u32,
    wire_data: Vec<u8>,
}

/// Fixed-capacity `512`-slot ring buffer storing single-frame (`PT = 96`) encrypted audio
/// packets indexed by `seq % 512` for low-latency NACK retransmission.
#[derive(Debug, Clone)]
pub struct RetransmitRingBuffer {
    slots: Vec<Option<StoredRtpPacket>>,
    current_seq: u16,
    total_added: u64,
}

impl Default for RetransmitRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl RetransmitRingBuffer {
    pub fn new() -> Self {
        Self {
            slots: vec![None; RTP_HISTORY_CAPACITY],
            current_seq: 0,
            total_added: 0,
        }
    }

    pub fn insert(&mut self, seq: u16, timestamp: u32, wire_data: Vec<u8>) {
        let idx = (seq as usize) % RTP_HISTORY_CAPACITY;
        if let Some(old) = self.slots[idx].as_mut() {
            old.wire_data.zeroize();
        }
        self.slots[idx] = Some(StoredRtpPacket {
            seq,
            timestamp,
            wire_data,
        });
        self.current_seq = seq;
        self.total_added = self.total_added.wrapping_add(1);
    }

    #[inline]
    fn insert_with<F>(&mut self, seq: u16, timestamp: u32, fill: F) -> Result<(), CoreError>
    where
        F: FnOnce(&mut Vec<u8>) -> Result<(), CoreError>,
    {
        let idx = (seq as usize) % RTP_HISTORY_CAPACITY;
        let mut buf = match self.slots[idx].take() {
            Some(pkt) => {
                let mut b = pkt.wire_data;
                b.clear();
                b
            }
            None => Vec::new(),
        };
        if let Err(err) = fill(&mut buf) {
            buf.zeroize();
            return Err(err);
        }
        self.slots[idx] = Some(StoredRtpPacket {
            seq,
            timestamp,
            wire_data: buf,
        });
        self.current_seq = seq;
        self.total_added = self.total_added.wrapping_add(1);
        Ok(())
    }

    pub fn get(&self, seq: u16) -> Option<&[u8]> {
        if self.total_added == 0 {
            return None;
        }
        let delta = self.current_seq.wrapping_sub(seq);
        if (delta as usize) >= RTP_HISTORY_CAPACITY {
            return None;
        }
        let idx = (seq as usize) % RTP_HISTORY_CAPACITY;
        match &self.slots[idx] {
            Some(pkt) if pkt.seq == seq => Some(pkt.wire_data.as_slice()),
            _ => None,
        }
    }

    pub fn get_timestamp(&self, seq: u16) -> Option<u32> {
        if self.total_added == 0 {
            return None;
        }
        let delta = self.current_seq.wrapping_sub(seq);
        if (delta as usize) >= RTP_HISTORY_CAPACITY {
            return None;
        }
        let idx = (seq as usize) % RTP_HISTORY_CAPACITY;
        match &self.slots[idx] {
            Some(pkt) if pkt.seq == seq => Some(pkt.timestamp),
            _ => None,
        }
    }
}

impl Drop for RetransmitRingBuffer {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            if let Some(pkt) = slot.as_mut() {
                pkt.wire_data.zeroize();
            }
        }
    }
}

/// Real-time telemetry counters reported by [`AudioFramer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AudioSenderStats {
    pub packets_sent: u64,
    pub nacks_received: u64,
    pub retransmits_sent: u64,
}

/// Alias for [`AudioSenderStats`].
pub type AudioFramerStats = AudioSenderStats;

/// Pure `sans-I/O` AirPlay 2 audio framer (`streamType = 96`) implementing Apple ALAC 23-bit
/// uncompressed escape encoding (`ct = 2`, `48 kHz` / `44.1 kHz`) and RFC 3551 `L16` Big-Endian
/// LPCM (`ct = 1`, `48 kHz`), RFC 2198 RED (`PT = 97`) packing, `ChaCha20-Poly1305` encryption,
/// and a `512`-packet NACK retransmission ring buffer (`0xD5` / `0xCD` -> `0xD6`).
pub struct AudioFramer {
    aead: ChaCha20Poly1305,
    apply_gain: bool,
    wire_format: RealtimeAudioFormat,
    use_redundant_audio: bool,
    seq: u16,
    rtp_ts: u32,
    packet_nonce: u64,
    red_history: VecDeque<(u32, Vec<u8>)>,
    ring_buffer: RetransmitRingBuffer,
    stats: AudioSenderStats,
    nack_sim_window_start_ns: Option<u64>,
    nack_sim_retransmits_in_window: u32,
    nack_wall_window_start: Option<Instant>,
    nack_wall_retransmits_in_window: u32,
    #[cfg(test)]
    fast_sim_skip_aead: bool,
}

impl Drop for AudioFramer {
    fn drop(&mut self) {
        for (_, buf) in &mut self.red_history {
            buf.zeroize();
        }
        self.red_history.clear();
        // `self.ring_buffer` and `self.aead` zeroize their buffers/key state on drop.
    }
}

impl AudioFramer {
    pub fn new(audio_key: &[u8; 32], apply_gain: bool) -> Self {
        Self::with_format(
            audio_key,
            apply_gain,
            RealtimeAudioFormat::Alac44kHz16BitStereo,
        )
    }

    pub fn with_format(
        audio_key: &[u8; 32],
        apply_gain: bool,
        wire_format: RealtimeAudioFormat,
    ) -> Self {
        Self {
            aead: ChaCha20Poly1305::new(Key::from_slice(audio_key)),
            apply_gain,
            wire_format,
            use_redundant_audio: true,
            seq: INITIAL_RTP_SEQ,
            rtp_ts: wire_format.initial_rtp_timestamp(),
            packet_nonce: 0,
            red_history: VecDeque::with_capacity(MAX_RED_REDUNDANT_FRAMES),
            ring_buffer: RetransmitRingBuffer::new(),
            stats: AudioSenderStats::default(),
            nack_sim_window_start_ns: None,
            nack_sim_retransmits_in_window: 0,
            nack_wall_window_start: None,
            nack_wall_retransmits_in_window: 0,
            #[cfg(test)]
            fast_sim_skip_aead: false,
        }
    }

    /// Configures whether outbound audio packets use RFC 2198 RED framing (`PT = 97`, `true`)
    /// or single-frame RTP framing (`PT = 96`, `false` when Phase 2 `SETUP` omitted
    /// `redundantAudio`).
    #[inline]
    pub const fn with_redundant_audio(mut self, enabled: bool) -> Self {
        self.use_redundant_audio = enabled;
        self
    }

    /// Returns `true` when emitting RFC 2198 RED (`PT = 97`) packets (`false` = single `PT = 96`).
    #[inline]
    pub const fn uses_redundant_audio(&self) -> bool {
        self.use_redundant_audio
    }

    #[cfg(test)]
    pub(crate) fn set_fast_sim_skip_aead(&mut self, skip: bool) {
        self.fast_sim_skip_aead = skip;
    }

    /// Returns the active lossless wire format (`48 kHz` ALAC, `48 kHz` LPCM, or `44.1 kHz` ALAC).
    #[inline]
    pub const fn wire_format(&self) -> RealtimeAudioFormat {
        self.wire_format
    }

    /// Returns the active audio sample rate (`48,000 Hz` or `44,100 Hz`).
    #[inline]
    pub const fn sample_rate(&self) -> u32 {
        self.wire_format.sample_rate()
    }

    /// Returns `true` when `+4.5 dB` TV loudness makeup gain is enabled (`false` by default = `0 dB` bit-exact).
    #[inline]
    pub const fn apply_gain(&self) -> bool {
        self.apply_gain
    }

    /// Returns the current RTP timestamp head (`sample_rate` initially, advancing by `+352` per frame).
    pub fn current_rtp_timestamp(&self) -> u32 {
        self.rtp_ts
    }

    /// Advances the RTP timestamp head forward after an idle/silence/hot-swap gap so new audio
    /// packets land dead-center inside the receiver's active PTP/NTP playout window instead of
    /// arriving seconds late. Clears stale pre-gap RFC 2198 RED history.
    pub fn resync_rtp_timestamp(&mut self, new_rtp_ts: u32) {
        self.rtp_ts = new_rtp_ts;
        for (_, buf) in &mut self.red_history {
            buf.zeroize();
        }
        self.red_history.clear();
    }

    /// Advances the RTP timestamp head by `dropped_frames * 352` samples when an upstream capture
    /// ring drops real-time audio frames for low-latency recovery, clearing pre-drop RFC 2198 RED
    /// history so discontinuous audio is never paired across the trim boundary.
    pub fn advance_rtp_for_dropped_frames(&mut self, dropped_frames: usize) {
        if dropped_frames == 0 || self.stats.packets_sent == 0 {
            return;
        }
        let delta_samples = (dropped_frames as u32).saturating_mul(ALAC_SAMPLES_PER_FRAME);
        self.resync_rtp_timestamp(self.rtp_ts.wrapping_add(delta_samples));
    }

    /// Returns the next RTP sequence number to be assigned.
    pub fn current_sequence(&self) -> u16 {
        self.seq
    }

    /// Returns a snapshot of audio framing & NACK retransmission telemetry.
    pub fn stats(&self) -> AudioSenderStats {
        self.stats
    }

    /// Returns a shared reference to the 512-packet NACK retransmission ring buffer.
    pub fn ring_buffer(&self) -> &RetransmitRingBuffer {
        &self.ring_buffer
    }

    /// Encodes a `1408`-byte `PcmS16Le` frame onto a stack ALAC (`1416B`) or LPCM (`1408B` S16BE)
    /// buffer according to [`Self::wire_format`] and frames it into an encrypted RFC 2198 RED
    /// (`PT = 97`) UDP datagram without intermediate heap allocations.
    #[inline]
    pub(crate) fn frame_pcm_s16le(&mut self, pcm: &[u8]) -> Result<Vec<u8>, CoreError> {
        match self.wire_format {
            RealtimeAudioFormat::Alac48kHz16BitStereo
            | RealtimeAudioFormat::Alac44kHz16BitStereo => {
                let mut alac_buf = [0u8; ALAC_APPLE_VERBATIM_BYTES];
                let res = encode_alac_apple_verbatim_slice(pcm, self.apply_gain, &mut alac_buf)
                    .and_then(|()| self.frame_alac_payload(&alac_buf));
                alac_buf.zeroize();
                res
            }
            RealtimeAudioFormat::Pcm48kHz16BitStereo => {
                let mut lpcm_buf = [0u8; RAW_PCM_FRAME_BYTES];
                let res = encode_lpcm_s16be_slice(pcm, self.apply_gain, &mut lpcm_buf)
                    .and_then(|()| self.frame_alac_payload(&lpcm_buf));
                lpcm_buf.zeroize();
                res
            }
        }
    }

    /// Encodes an [`AudioFrame`] (`PcmS16Le` -> ALAC or pre-encoded `Alac`) into an encrypted
    /// RFC 2198 RED (`PT = 97`) UDP datagram and caches the single-frame (`PT = 96`) packet
    /// in the 512-packet NACK ring buffer.
    pub fn frame_audio(&mut self, frame: &AudioFrame) -> Result<Vec<u8>, CoreError> {
        match frame.format {
            AudioFormat::PcmS16Le => self.frame_pcm_s16le(&frame.payload),
            AudioFormat::Alac => {
                if frame.payload.is_empty() {
                    return Err(CoreError::InvalidArgument(
                        "pre-encoded ALAC audio frame payload cannot be empty".to_string(),
                    ));
                }
                self.frame_alac_payload(&frame.payload)
            }
            other => Err(CoreError::Unsupported(format!(
                "ThrowBeam AudioFramer requires PcmS16Le or Alac, got {other:?}"
            ))),
        }
    }

    /// Frames a pre-encoded ALAC/LPCM payload into an encrypted RFC 2198 RED (`PT = 97`) or
    /// single-frame (`PT = 96`, when `uses_redundant_audio() == false`) UDP datagram.
    pub fn frame_alac_payload(&mut self, alac_payload: &[u8]) -> Result<Vec<u8>, CoreError> {
        if alac_payload.is_empty() || alac_payload.len() > MAX_RED_PLAIN_PAYLOAD_BYTES {
            return Err(CoreError::InvalidArgument(format!(
                "ALAC payload length {} outside allowed 1..={MAX_RED_PLAIN_PAYLOAD_BYTES}",
                alac_payload.len()
            )));
        }

        let seq = self.seq;
        let ts = self.rtp_ts;

        if !self.use_redundant_audio {
            let hdr_single = RtpHeader {
                payload_type: RTP_PAYLOAD_TYPE_AUDIO,
                seq,
                timestamp: ts,
                ssrc: 0,
            }
            .pack();

            let wire_len = RTP_HEADER_LEN + alac_payload.len() + AEAD_TAG_LEN + NONCE_TRAILER_LEN;
            let mut wire = Vec::with_capacity(wire_len);
            wire.extend_from_slice(&hdr_single);
            wire.extend_from_slice(alac_payload);

            #[cfg(test)]
            if self.fast_sim_skip_aead {
                let nonce = self.packet_nonce;
                self.packet_nonce = self.packet_nonce.wrapping_add(1);
                wire.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
                wire.extend_from_slice(&nonce.to_le_bytes());
                self.seq = self.seq.wrapping_add(1);
                self.rtp_ts = self.rtp_ts.wrapping_add(ALAC_SAMPLES_PER_FRAME);
                self.stats.packets_sent = self.stats.packets_sent.wrapping_add(1);
                return Ok(wire);
            }

            let nonce = self.packet_nonce;
            self.packet_nonce = self.packet_nonce.wrapping_add(1);
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[4..12].copy_from_slice(&nonce.to_le_bytes());
            let tag = self
                .aead
                .encrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    &hdr_single[4..12],
                    &mut wire[RTP_HEADER_LEN..],
                )
                .map_err(|e| {
                    CoreError::Crypto(format!("audio ChaCha20-Poly1305 encryption failed: {e}"))
                })?;
            wire.extend_from_slice(tag.as_slice());
            wire.extend_from_slice(&nonce.to_le_bytes());

            let wire_slice = wire.as_slice();
            self.ring_buffer.insert_with(seq, ts, |slot_buf| {
                slot_buf.reserve(wire_slice.len());
                slot_buf.extend_from_slice(wire_slice);
                Ok(())
            })?;

            self.seq = self.seq.wrapping_add(1);
            self.rtp_ts = self.rtp_ts.wrapping_add(ALAC_SAMPLES_PER_FRAME);
            self.stats.packets_sent = self.stats.packets_sent.wrapping_add(1);
            return Ok(wire);
        }

        // Select up to 2 prior frames that fit within MAX_RED_PLAIN_PAYLOAD_BYTES (1436B) on stack
        let mut selected: [(u32, &[u8]); MAX_RED_REDUNDANT_FRAMES] =
            [(0, &[]); MAX_RED_REDUNDANT_FRAMES];
        let mut selected_len = 0usize;
        let mut used = 1 + alac_payload.len();
        for (prev_ts, prev_data) in self.red_history.iter().rev() {
            if selected_len == MAX_RED_REDUNDANT_FRAMES {
                break;
            }
            let offset = ts.wrapping_sub(*prev_ts);
            if prev_data.is_empty()
                || prev_data.len() > 0x3FF
                || offset == 0
                || offset > 0x3FFF
                || used + 4 + prev_data.len() > MAX_RED_PLAIN_PAYLOAD_BYTES
            {
                break;
            }
            selected[selected_len] = (*prev_ts, prev_data.as_slice());
            selected_len += 1;
            used += 4 + prev_data.len();
        }
        selected[..selected_len].reverse();

        let hdr_red = RtpHeader {
            payload_type: RTP_PAYLOAD_TYPE_AUDIO_RED,
            seq,
            timestamp: ts,
            ssrc: 0,
        }
        .pack();

        let wire_red_len = RTP_HEADER_LEN + used + AEAD_TAG_LEN + NONCE_TRAILER_LEN;
        let mut wire_red = Vec::with_capacity(wire_red_len);
        wire_red.extend_from_slice(&hdr_red);
        for &(prev_ts, prev_data) in &selected[..selected_len] {
            let offset = ts.wrapping_sub(prev_ts);
            let len = prev_data.len();
            wire_red.push(0x80 | RTP_PAYLOAD_TYPE_AUDIO);
            wire_red.push((offset >> 6) as u8);
            wire_red.push((((offset & 0x3F) << 2) | ((len >> 8) as u32)) as u8);
            wire_red.push((len & 0xFF) as u8);
        }
        wire_red.push(RTP_PAYLOAD_TYPE_AUDIO);

        let ct_start = wire_red.len();
        for &(_, prev_data) in &selected[..selected_len] {
            wire_red.extend_from_slice(prev_data);
        }
        wire_red.extend_from_slice(alac_payload);

        #[cfg(test)]
        if self.fast_sim_skip_aead {
            let nonce_red = self.packet_nonce;
            self.packet_nonce = self
                .packet_nonce
                .wrapping_add(1 + usize::from(selected_len > 0) as u64);
            wire_red.extend_from_slice(&[0u8; AEAD_TAG_LEN]);
            wire_red.extend_from_slice(&nonce_red.to_le_bytes());
            self.seq = self.seq.wrapping_add(1);
            self.rtp_ts = self.rtp_ts.wrapping_add(ALAC_SAMPLES_PER_FRAME);
            self.stats.packets_sent = self.stats.packets_sent.wrapping_add(1);
            return Ok(wire_red);
        }

        let nonce_red = self.packet_nonce;
        self.packet_nonce = self.packet_nonce.wrapping_add(1);
        let mut nonce_red_bytes = [0u8; 12];
        nonce_red_bytes[4..12].copy_from_slice(&nonce_red.to_le_bytes());
        let tag_red = self
            .aead
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_red_bytes),
                &hdr_red[4..12],
                &mut wire_red[ct_start..],
            )
            .map_err(|e| {
                CoreError::Crypto(format!("audio ChaCha20-Poly1305 encryption failed: {e}"))
            })?;
        wire_red.extend_from_slice(tag_red.as_slice());
        wire_red.extend_from_slice(&nonce_red.to_le_bytes());

        // Single-frame PT = 96 packet for NACK ring buffer (reusing ring slot buffer in-place)
        let hdr_single = RtpHeader {
            payload_type: RTP_PAYLOAD_TYPE_AUDIO,
            seq,
            timestamp: ts,
            ssrc: 0,
        }
        .pack();

        if selected_len == 0 {
            let ct_and_trailer = &wire_red[ct_start..];
            self.ring_buffer.insert_with(seq, ts, |slot_buf| {
                slot_buf.reserve(RTP_HEADER_LEN + ct_and_trailer.len());
                slot_buf.extend_from_slice(&hdr_single);
                slot_buf.extend_from_slice(ct_and_trailer);
                Ok(())
            })?;
        } else {
            let nonce_single = self.packet_nonce;
            self.packet_nonce = self.packet_nonce.wrapping_add(1);
            let aead = &self.aead;
            self.ring_buffer.insert_with(seq, ts, |slot_buf| {
                slot_buf.reserve(
                    RTP_HEADER_LEN + alac_payload.len() + AEAD_TAG_LEN + NONCE_TRAILER_LEN,
                );
                slot_buf.extend_from_slice(&hdr_single);
                slot_buf.extend_from_slice(alac_payload);
                let mut nonce_single_bytes = [0u8; 12];
                nonce_single_bytes[4..12].copy_from_slice(&nonce_single.to_le_bytes());
                let tag_single = aead
                    .encrypt_in_place_detached(
                        Nonce::from_slice(&nonce_single_bytes),
                        &hdr_single[4..12],
                        &mut slot_buf[RTP_HEADER_LEN..],
                    )
                    .map_err(|e| {
                        CoreError::Crypto(format!("audio ChaCha20-Poly1305 encryption failed: {e}"))
                    })?;
                slot_buf.extend_from_slice(tag_single.as_slice());
                slot_buf.extend_from_slice(&nonce_single.to_le_bytes());
                Ok(())
            })?;
        }

        let mut hist_buf = if self.red_history.len() == MAX_RED_REDUNDANT_FRAMES {
            self.red_history
                .pop_front()
                .map(|(_, b)| b)
                .unwrap_or_default()
        } else {
            Vec::with_capacity(alac_payload.len())
        };
        hist_buf.clear();
        hist_buf.extend_from_slice(alac_payload);
        self.red_history.push_back((ts, hist_buf));

        self.seq = self.seq.wrapping_add(1);
        self.rtp_ts = self.rtp_ts.wrapping_add(ALAC_SAMPLES_PER_FRAME);
        self.stats.packets_sent = self.stats.packets_sent.wrapping_add(1);
        Ok(wire_red)
    }

    /// Parses an incoming AirPlay `PT = 0xD5` or RFC 4585 Generic NACK `PT = 0xCD` datagram
    /// using an explicit monotonic sans-I/O timestamp `now_ns` for per-second rate limiting,
    /// returning deduplicated, bounded (`<= MAX_NACK_RETRANSMITS_PER_DATAGRAM`) retransmission
    /// datagrams (`[0x80, 0xD6, seq_hi, seq_lo] || stored_wire`) ready for `AudioControlUdp`.
    pub fn handle_nack_datagram_at(&mut self, now_ns: u64, data: &[u8]) -> Vec<Vec<u8>> {
        let reset_window = self
            .nack_sim_window_start_ns
            .is_none_or(|start| now_ns.saturating_sub(start) >= 1_000_000_000);
        if reset_window {
            self.nack_sim_window_start_ns = Some(now_ns);
            self.nack_sim_retransmits_in_window = 0;
        }
        let budget = MAX_NACK_RETRANSMITS_PER_SEC
            .saturating_sub(self.nack_sim_retransmits_in_window) as usize;
        let resends = self.handle_nack_with_budget(data, budget);
        self.nack_sim_retransmits_in_window = self
            .nack_sim_retransmits_in_window
            .saturating_add(resends.len() as u32);
        resends
    }

    /// Parses an incoming AirPlay `PT = 0xD5` or RFC 4585 Generic NACK `PT = 0xCD` datagram
    /// and returns zero or more deduplicated, rate-limited `[0x80, 0xD6, seq_hi, seq_lo] || stored_wire`
    /// retransmission UDP datagrams ready to send over `AudioControlUdp`.
    pub fn handle_nack_datagram(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let reset_window = self
            .nack_wall_window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= Duration::from_secs(1));
        if reset_window {
            self.nack_wall_window_start = Some(now);
            self.nack_wall_retransmits_in_window = 0;
        }
        let budget = MAX_NACK_RETRANSMITS_PER_SEC
            .saturating_sub(self.nack_wall_retransmits_in_window) as usize;
        let resends = self.handle_nack_with_budget(data, budget);
        self.nack_wall_retransmits_in_window = self
            .nack_wall_retransmits_in_window
            .saturating_add(resends.len() as u32);
        resends
    }

    fn handle_nack_with_budget(&mut self, data: &[u8], rate_budget: usize) -> Vec<Vec<u8>> {
        if data.len() < 8 {
            return Vec::new();
        }
        let raw_pt = data[1];
        let pt = raw_pt & 0x7F;
        let max_emitted = rate_budget.min(MAX_NACK_RETRANSMITS_PER_DATAGRAM);

        let mut requested_seqs = Vec::with_capacity(max_emitted);
        let push_unique = |list: &mut Vec<u16>, seq: u16| {
            if list.len() < MAX_NACK_RETRANSMITS_PER_DATAGRAM && !list.contains(&seq) {
                list.push(seq);
            }
        };

        if raw_pt == RTP_PAYLOAD_TYPE_NACK || pt == (RTP_PAYLOAD_TYPE_NACK & 0x7F) {
            let word1 = u16::from_be_bytes([data[2], data[3]]);
            let word2 = u16::from_be_bytes([data[4], data[5]]);
            let word3 = u16::from_be_bytes([data[6], data[7]]);
            // Standard Apple RAOP / AirPlay 2 RTCP `0xD5` Retransmit Request layout
            // (live-verified on Apple TV `AirTunes/1005.13.2`):
            //   `[0x80, 0xD5, rtcp_len=0x0001, seq_start, count]`
            // Fall back to compact synthetic layout `[0x80, 0xD5, seq_start, count, 0x0000]`
            // when trailing bytes `data[6..8]` are zero.
            let (seq_start, count) = if word3 > 0 && word1 == 1 {
                (word2, word3)
            } else {
                (word1, word2)
            };
            self.stats.nacks_received = self.stats.nacks_received.wrapping_add(1);
            if max_emitted == 0 {
                return Vec::new();
            }
            let bounded = count.min(MAX_NACK_RANGE_COUNT);
            for i in 0..bounded {
                push_unique(&mut requested_seqs, seq_start.wrapping_add(i));
            }
        } else if raw_pt == RTP_PAYLOAD_TYPE_RFC4585_NACK
            || pt == (RTP_PAYLOAD_TYPE_RFC4585_NACK & 0x7F)
        {
            if data.len() < 16 {
                return Vec::new();
            }
            self.stats.nacks_received = self.stats.nacks_received.wrapping_add(1);
            if max_emitted == 0 {
                return Vec::new();
            }
            let mut offset = 12usize;
            let mut fci_blocks = 0usize;
            while offset + 4 <= data.len()
                && fci_blocks < MAX_RFC4585_FCI_BLOCKS
                && requested_seqs.len() < MAX_NACK_RETRANSMITS_PER_DATAGRAM
            {
                let pid = u16::from_be_bytes([data[offset], data[offset + 1]]);
                let blp = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                push_unique(&mut requested_seqs, pid);
                for bit in 0..16u16 {
                    if requested_seqs.len() >= MAX_NACK_RETRANSMITS_PER_DATAGRAM {
                        break;
                    }
                    if (blp & (1u16 << bit)) != 0 {
                        push_unique(&mut requested_seqs, pid.wrapping_add(1 + bit));
                    }
                }
                offset += 4;
                fci_blocks += 1;
            }
        } else {
            return Vec::new();
        }

        let mut resends = Vec::with_capacity(requested_seqs.len().min(max_emitted));
        for seq in requested_seqs {
            if resends.len() >= max_emitted {
                break;
            }
            if let Some(pkt) = self.ring_buffer.get(seq) {
                let mut resend = Vec::with_capacity(4 + pkt.len());
                resend.push(0x80);
                resend.push(RTP_PAYLOAD_TYPE_RESEND);
                resend.extend_from_slice(&seq.to_be_bytes());
                resend.extend_from_slice(pkt);
                resends.push(resend);
                self.stats.retransmits_sent = self.stats.retransmits_sent.wrapping_add(1);
            }
        }
        resends
    }
}

/// Pure-Rust stereo `352`-sample (`1408B`) A-major triad chime generator (`48 kHz` or `44.1 kHz`,
/// `440 Hz`, `554.37 Hz`, `659.25 Hz`) with subtle L/R pan and phase continuity.
pub struct StereoTestToneGenerator {
    sample_rate: u32,
    sequence: u64,
    sample_cursor: u64,
}

impl Default for StereoTestToneGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl StereoTestToneGenerator {
    pub fn new() -> Self {
        Self::with_sample_rate(ALAC_SAMPLE_RATE)
    }

    pub fn with_sample_rate(sample_rate: u32) -> Self {
        Self {
            sample_rate: if sample_rate == 0 {
                ALAC_SAMPLE_RATE
            } else {
                sample_rate
            },
            sequence: 0,
            sample_cursor: 0,
        }
    }

    #[inline]
    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    pub fn next_frame(&mut self) -> AudioFrame {
        let mut payload = Vec::with_capacity(RAW_PCM_FRAME_BYTES);
        let sr = self.sample_rate.max(1);
        let pts_ns = ((self.sample_cursor as u128 * 1_000_000_000) / sr as u128) as u64;

        for i in 0..ALAC_SAMPLES_PER_FRAME as usize {
            let t = (self.sample_cursor + i as u64) as f64 / sr as f64;
            let triad = ((TAU * 440.0 * t).sin()
                + 0.8 * (TAU * 554.37 * t).sin()
                + 0.7 * (TAU * 659.25 * t).sin())
                / 2.5;
            let envelope = 0.35 + 0.65 * (-2.2 * (t % 2.0)).exp();
            let lfo = (TAU * 0.35 * t).sin();
            let amp = 8_000.0 * envelope;

            let left = (triad * amp * (0.85 + 0.15 * lfo))
                .round()
                .clamp(-32_768.0, 32_767.0) as i16;
            let right = (triad * amp * (0.85 - 0.15 * lfo))
                .round()
                .clamp(-32_768.0, 32_767.0) as i16;

            payload.extend_from_slice(&left.to_le_bytes());
            payload.extend_from_slice(&right.to_le_bytes());
        }

        let seq = self.sequence;
        self.sequence += 1;
        self.sample_cursor += ALAC_SAMPLES_PER_FRAME as u64;

        AudioFrame {
            sequence: seq,
            sample_rate: sr,
            channels: ALAC_CHANNELS,
            samples_per_channel: ALAC_SAMPLES_PER_FRAME,
            pts_ns,
            format: AudioFormat::PcmS16Le,
            payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitReader<'a> {
        data: &'a [u8],
        bit_pos: usize,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data, bit_pos: 0 }
        }

        fn read_bits(&mut self, count: usize) -> u64 {
            let mut val = 0u64;
            for _ in 0..count {
                let byte = self.data[self.bit_pos / 8];
                let shift = 7 - (self.bit_pos % 8);
                val = (val << 1) | (((byte >> shift) & 1) as u64);
                self.bit_pos += 1;
            }
            val
        }
    }

    #[test]
    fn test_alac_apple_verbatim_bitstream_and_validation() {
        for bad_len in [0usize, 1407, 1409] {
            let bad = vec![0u8; bad_len];
            assert!(matches!(
                encode_alac_apple_verbatim(&bad, false),
                Err(CoreError::InvalidArgument(_))
            ));
        }

        let mut pcm = Vec::with_capacity(RAW_PCM_FRAME_BYTES);
        for i in 0..ALAC_SAMPLES_PER_FRAME as usize {
            let l: i16 = match i {
                0 => i16::MIN,
                1 => i16::MAX,
                _ => (i as i32 * 173 - 10_000) as i16,
            };
            let r: i16 = match i {
                0 => i16::MAX,
                1 => i16::MIN,
                _ => (i as i32 * -131 + 5_000) as i16,
            };
            pcm.extend_from_slice(&l.to_le_bytes());
            pcm.extend_from_slice(&r.to_le_bytes());
        }

        let alac = encode_alac_apple_verbatim(&pcm, false).expect("encode verbatim ALAC");
        assert_eq!(alac.len(), ALAC_APPLE_VERBATIM_BYTES);
        assert_eq!(&alac[..3], &[0x20, 0x00, 0x12]);
        assert_eq!(alac[ALAC_APPLE_VERBATIM_BYTES - 1], 0xC0);

        let mut br = BitReader::new(&alac);
        assert_eq!(br.read_bits(3), 1);
        assert_eq!(br.read_bits(4), 0);
        assert_eq!(br.read_bits(12), 0);
        assert_eq!(br.read_bits(1), 1);
        assert_eq!(br.read_bits(2), 0);
        assert_eq!(br.read_bits(1), 1);
        assert_eq!(br.read_bits(32), ALAC_SAMPLES_PER_FRAME as u64);

        for i in 0..ALAC_SAMPLES_PER_FRAME as usize {
            let l_read = br.read_bits(16) as u16;
            let r_read = br.read_bits(16) as u16;
            let l_exp = u16::from_le_bytes([pcm[i * 4], pcm[i * 4 + 1]]);
            let r_exp = u16::from_le_bytes([pcm[i * 4 + 2], pcm[i * 4 + 3]]);
            assert_eq!(l_read, l_exp);
            assert_eq!(r_read, r_exp);
        }
        assert_eq!(br.read_bits(3), 7);
        assert_eq!(br.bit_pos, 11_322);
    }

    #[test]
    fn test_audio_framer_red_encryption_and_nack_retransmit() {
        let key = [0x5Au8; 32];
        let mut framer = AudioFramer::new(&key, false);

        // 3 compact 200-byte pre-encoded ALAC payloads so all 3 fit inside 1436B RED budget
        let f1 = vec![0x11u8; 200];
        let f2 = vec![0x22u8; 200];
        let f3 = vec![0x33u8; 200];

        let pkt1 = framer.frame_alac_payload(&f1).expect("pkt1");
        let pkt2 = framer.frame_alac_payload(&f2).expect("pkt2");
        let pkt3 = framer.frame_alac_payload(&f3).expect("pkt3");

        let (hdr3, plain3) = decrypt_audio_packet(&pkt3, &key).expect("decrypt pkt3");
        assert_eq!(hdr3.payload_type, RTP_PAYLOAD_TYPE_AUDIO_RED);
        assert_eq!(hdr3.seq, 3);
        assert_eq!(hdr3.timestamp, INITIAL_RTP_TIMESTAMP + 704);
        assert_eq!(plain3.len(), 600);
        assert_eq!(&plain3[..200], f1.as_slice());
        assert_eq!(&plain3[200..400], f2.as_slice());
        assert_eq!(&plain3[400..600], f3.as_slice());

        let (blocks, prefix_len) = parse_red_prefix(&pkt3[RTP_HEADER_LEN..]).expect("red prefix");
        assert_eq!(prefix_len, 9);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].timestamp_offset, 704);
        assert_eq!(blocks[1].timestamp_offset, 352);

        // AirPlay PT = 0xD5 NACK for seq 1..=2
        let nack_d5 = [
            0x80u8,
            RTP_PAYLOAD_TYPE_NACK,
            0x00,
            0x01,
            0x00,
            0x02,
            0x00,
            0x00,
        ];
        let resends = framer.handle_nack_datagram(&nack_d5);
        assert_eq!(resends.len(), 2);
        assert_eq!(
            &resends[0][..4],
            &[0x80, RTP_PAYLOAD_TYPE_RESEND, 0x00, 0x01]
        );
        let (rh1, rp1) = decrypt_audio_packet(&resends[0][4..], &key).expect("decrypt resend 1");
        assert_eq!(rh1.payload_type, RTP_PAYLOAD_TYPE_AUDIO);
        assert_eq!(rh1.seq, 1);
        assert_eq!(rp1, f1);

        // RFC 4585 PT = 0xCD Generic NACK for seq 2 and 3 (PID=2, BLP=0x0001)
        let nack_cd = pack_rfc4585_nack(0, 0, 2, 0x0001);
        let resends_cd = framer.handle_nack_datagram(&nack_cd);
        assert_eq!(resends_cd.len(), 2);
        assert_eq!(framer.stats().packets_sent, 3);
        assert_eq!(framer.stats().nacks_received, 2);
        assert_eq!(framer.stats().retransmits_sent, 4);
        let _ = (pkt1, pkt2);
    }

    #[test]
    fn test_fused_alac_gain_and_in_place_red_ring_wraparound_equivalence() {
        let mut pcm = Vec::with_capacity(RAW_PCM_FRAME_BYTES);
        let special: [i16; 10] = [
            0,
            i16::MIN,
            i16::MAX,
            -14_880,
            14_880,
            -14_881,
            14_881,
            -25_000,
            25_000,
            -1,
        ];
        for i in 0..ALAC_SAMPLES_PER_FRAME as usize {
            let l = if i < special.len() {
                special[i]
            } else {
                ((i as i32 * 211) - 31_000).clamp(-32_768, 32_767) as i16
            };
            let r = if i < special.len() {
                special[special.len() - 1 - i]
            } else {
                ((i as i32 * -193) + 30_500).clamp(-32_768, 32_767) as i16
            };
            pcm.extend_from_slice(&l.to_le_bytes());
            pcm.extend_from_slice(&r.to_le_bytes());
        }

        let fused = encode_alac_apple_verbatim(&pcm, true).expect("fused ALAC+gain");
        let separate =
            encode_alac_apple_verbatim(&apply_tv_loudness_gain(&pcm), false).expect("separate");
        assert_eq!(fused, separate);

        // Exercise >512 packets to wrap RetransmitRingBuffer slots and red_history buffer reuse
        let key = [0xA5u8; 32];
        let mut framer = AudioFramer::new(&key, true);
        let frame = AudioFrame {
            sequence: 0,
            sample_rate: ALAC_SAMPLE_RATE,
            channels: ALAC_CHANNELS,
            samples_per_channel: ALAC_SAMPLES_PER_FRAME,
            pts_ns: 0,
            format: AudioFormat::PcmS16Le,
            payload: pcm,
        };

        for idx in 0..600u16 {
            let wire_red = framer.frame_audio(&frame).expect("frame_audio");
            if idx == 0 || idx == 599 {
                let (hdr, plain) = decrypt_audio_packet(&wire_red, &key).expect("decrypt RED");
                assert_eq!(hdr.payload_type, RTP_PAYLOAD_TYPE_AUDIO_RED);
                assert_eq!(hdr.seq, INITIAL_RTP_SEQ.wrapping_add(idx));
                assert_eq!(plain, fused);
            }
        }

        // Verify wrapped slot NACK retransmit decrypts cleanly to exact ALAC payload
        let target_seq = INITIAL_RTP_SEQ.wrapping_add(599);
        let nack = pack_rfc4585_nack(0, 0, target_seq, 0);
        let resends = framer.handle_nack_datagram(&nack);
        assert_eq!(resends.len(), 1);
        let (rh, rp) =
            decrypt_audio_packet(&resends[0][4..], &key).expect("decrypt wrapped resend");
        assert_eq!(rh.payload_type, RTP_PAYLOAD_TYPE_AUDIO);
        assert_eq!(rh.seq, target_seq);
        assert_eq!(rp, fused);
    }

    #[test]
    fn test_bit_exact_0db_full_16bit_dynamic_range_roundtrip_alac48k_lpcm48k_and_alac44k1() {
        let key = [0x3Cu8; 32];
        let mut framer_alac_48k =
            AudioFramer::with_format(&key, false, RealtimeAudioFormat::Alac48kHz16BitStereo);
        let mut framer_pcm_48k =
            AudioFramer::with_format(&key, false, RealtimeAudioFormat::Pcm48kHz16BitStereo);
        let mut framer_alac_44k =
            AudioFramer::with_format(&key, false, RealtimeAudioFormat::Alac44kHz16BitStereo);
        assert!(!framer_alac_48k.apply_gain());
        assert_eq!(framer_alac_48k.sample_rate(), 48_000);
        assert_eq!(framer_pcm_48k.sample_rate(), 48_000);
        assert_eq!(framer_alac_44k.sample_rate(), 44_100);
        assert_eq!(audio_frame_duration_ns(48_000), 7_333_333);
        assert_eq!(audio_frame_duration_ns(44_100), 7_981_859);

        // Sweep EVERY single 16-bit signed sample in `i16::MIN..=i16::MAX` (`65,536` values;
        // `187 * 352 = 65,824` stereo pairs, with L = v and R = !v) and prove 0 bit error!
        let total_frames = 187usize;
        let mut cur_val: i32 = i32::from(i16::MIN);
        for frame_idx in 0..total_frames {
            let mut pcm = Vec::with_capacity(RAW_PCM_FRAME_BYTES);
            for _ in 0..ALAC_SAMPLES_PER_FRAME as usize {
                let s = (cur_val.clamp(i32::from(i16::MIN), i32::from(i16::MAX))) as i16;
                let comp = !s;
                pcm.extend_from_slice(&s.to_le_bytes());
                pcm.extend_from_slice(&comp.to_le_bytes());
                if cur_val < i32::from(i16::MAX) {
                    cur_val += 1;
                }
            }

            let af_48k = AudioFrame {
                sequence: frame_idx as u64,
                sample_rate: 48_000,
                channels: 2,
                samples_per_channel: ALAC_SAMPLES_PER_FRAME,
                pts_ns: (frame_idx as u64) * 7_333_333,
                format: AudioFormat::PcmS16Le,
                payload: pcm.clone(),
            };
            let af_44k = AudioFrame {
                sample_rate: 44_100,
                pts_ns: (frame_idx as u64) * 7_981_859,
                ..af_48k.clone()
            };

            // 1. 48 kHz ALAC (0x100000, ct = 2, 1416B verbatim) -> decrypt -> decode -> exact 0-bit diff
            let wire_alac_48k = framer_alac_48k
                .frame_audio(&af_48k)
                .expect("frame alac 48k");
            assert!(wire_alac_48k.len() <= MAX_AUDIO_UDP_MTU);
            let (hdr_a48, plain_a48) =
                decrypt_audio_packet(&wire_alac_48k, &key).expect("decrypt alac 48k");
            assert_eq!(
                hdr_a48.timestamp,
                48_000u32.wrapping_add((frame_idx as u32) * ALAC_SAMPLES_PER_FRAME)
            );
            let decoded_a48 =
                decode_alac_apple_verbatim(&plain_a48).expect("decode alac 48k verbatim");
            assert_eq!(
                decoded_a48, pcm,
                "0 dB ALAC 48 kHz bit error on frame {frame_idx}"
            );

            // 2. 48 kHz LPCM (0x8000, ct = 1, 1408B RFC 3551 L16 S16BE) -> decrypt -> decode -> exact 0-bit diff
            let wire_pcm_48k = framer_pcm_48k.frame_audio(&af_48k).expect("frame lpcm 48k");
            assert_eq!(
                wire_pcm_48k.len(),
                1445,
                "encrypted 48k LPCM RED packet is 1445B <= 1472 MTU"
            );
            let (hdr_p48, plain_p48) =
                decrypt_audio_packet(&wire_pcm_48k, &key).expect("decrypt lpcm 48k");
            assert_eq!(
                hdr_p48.timestamp,
                48_000u32.wrapping_add((frame_idx as u32) * ALAC_SAMPLES_PER_FRAME)
            );
            let decoded_p48 = decode_lpcm_s16be(&plain_p48).expect("decode lpcm 48k");
            assert_eq!(
                decoded_p48, pcm,
                "0 dB LPCM 48 kHz bit error on frame {frame_idx}"
            );

            // 3. 44.1 kHz ALAC (0x40000, ct = 2) -> decrypt -> decode -> exact 0-bit diff
            let wire_alac_44k = framer_alac_44k
                .frame_audio(&af_44k)
                .expect("frame alac 44.1k");
            let (hdr_a44, plain_a44) =
                decrypt_audio_packet(&wire_alac_44k, &key).expect("decrypt alac 44.1k");
            assert_eq!(
                hdr_a44.timestamp,
                44_100u32.wrapping_add((frame_idx as u32) * ALAC_SAMPLES_PER_FRAME)
            );
            let decoded_a44 =
                decode_alac_apple_verbatim(&plain_a44).expect("decode alac 44.1k verbatim");
            assert_eq!(
                decoded_a44, pcm,
                "0 dB ALAC 44.1 kHz bit error on frame {frame_idx}"
            );
        }
        assert_eq!(cur_val, i32::from(i16::MAX));
    }

    #[test]
    fn test_nack_amplification_caps_deduplication_and_per_second_rate_limit() {
        let key = [0x5Au8; 32];
        let mut framer = AudioFramer::new(&key, false);
        let payload = vec![0x33u8; 64];
        for _ in 0..320 {
            framer
                .frame_alac_payload(&payload)
                .expect("populate 320 packets in ring");
        }

        let t0: u64 = 10_000_000_000;

        // 1. Malicious 0xD5 requesting 1024 packets must be capped at 32 per datagram.
        let mut huge_d5 = [0u8; 8];
        huge_d5[0] = 0x80;
        huge_d5[1] = RTP_PAYLOAD_TYPE_NACK;
        huge_d5[2..4].copy_from_slice(&INITIAL_RTP_SEQ.to_be_bytes());
        huge_d5[4..6].copy_from_slice(&1024u16.to_be_bytes());
        let resends_d5 = framer.handle_nack_datagram_at(t0, &huge_d5);
        assert_eq!(resends_d5.len(), MAX_NACK_RETRANSMITS_PER_DATAGRAM);

        // 2. Malicious ~2 KiB RFC 4585 0xCD packet repeating overlapping pid/blp=0xFFFF (~500 FCIs)
        // must be deduplicated and strictly capped at <= 32 retransmits.
        let mut huge_cd = Vec::with_capacity(12 + 500 * 4);
        huge_cd.extend_from_slice(&[0x81, RTP_PAYLOAD_TYPE_RFC4585_NACK, 0x01, 0xF6]);
        huge_cd.extend_from_slice(&[0u8; 8]); // sender + media SSRC
        for i in 0..500u16 {
            let pid = INITIAL_RTP_SEQ.wrapping_add(i % 200);
            huge_cd.extend_from_slice(&pid.to_be_bytes());
            huge_cd.extend_from_slice(&0xFFFFu16.to_be_bytes());
        }
        assert!(huge_cd.len() >= 2000);
        let resends_cd = framer.handle_nack_datagram_at(t0 + 1_000_000, &huge_cd);
        assert_eq!(resends_cd.len(), MAX_NACK_RETRANSMITS_PER_DATAGRAM);
        let mut seen = std::collections::BTreeSet::new();
        for pkt in &resends_cd {
            let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
            assert!(seen.insert(seq), "duplicate retransmit for seq {seq}");
        }

        // 3. Duplicate FCI blocks requesting the exact same 2 sequences must only emit 2 resends.
        let mut dup_cd = Vec::with_capacity(12 + 64 * 4);
        dup_cd.extend_from_slice(&[0x81, RTP_PAYLOAD_TYPE_RFC4585_NACK, 0x00, 0x42]);
        dup_cd.extend_from_slice(&[0u8; 8]);
        for _ in 0..64 {
            dup_cd.extend_from_slice(&50u16.to_be_bytes());
            dup_cd.extend_from_slice(&0x0001u16.to_be_bytes()); // seq 50 and 51 only
        }
        let resends_dup = framer.handle_nack_datagram_at(t0 + 2_000_000, &dup_cd);
        assert_eq!(resends_dup.len(), 2);

        // 4. Sustained NACK flood within 1 second must hit MAX_NACK_RETRANSMITS_PER_SEC (256),
        // then recover cleanly once the 1-second window advances.
        let mut total_in_sec = resends_d5.len() + resends_cd.len() + resends_dup.len();
        for step in 3..40u64 {
            let batch = framer.handle_nack_datagram_at(t0 + step * 10_000_000, &huge_d5);
            total_in_sec += batch.len();
        }
        assert_eq!(
            total_in_sec, MAX_NACK_RETRANSMITS_PER_SEC as usize,
            "per-second retransmit rate must be capped at MAX_NACK_RETRANSMITS_PER_SEC"
        );
        let after_window = framer.handle_nack_datagram_at(t0 + 1_000_000_000, &huge_d5);
        assert_eq!(after_window.len(), MAX_NACK_RETRANSMITS_PER_DATAGRAM);
    }

    #[test]
    fn test_audio_framer_non_red_pt96_fallback_and_nack_retransmit() {
        let key = [0x5Au8; 32];
        let mut framer =
            AudioFramer::with_format(&key, false, RealtimeAudioFormat::Alac44kHz16BitStereo)
                .with_redundant_audio(false);
        assert!(!framer.uses_redundant_audio());

        let mut tone = StereoTestToneGenerator::with_sample_rate(ALAC_SAMPLE_RATE);
        let mut expected_pcms = Vec::new();
        for idx in 0..4usize {
            let af = tone.next_frame();
            let wire = framer.frame_audio(&af).expect("frame non-RED PT=96 audio");
            // 12B RTP header + 1416B verbatim ALAC + 16B tag + 8B nonce = 1452B (1B shorter than PT=97 RED)
            assert_eq!(
                wire.len(),
                RTP_HEADER_LEN + ALAC_APPLE_VERBATIM_BYTES + 16 + 8
            );
            assert_eq!(wire[1] & 0x7F, RTP_PAYLOAD_TYPE_AUDIO);
            let (hdr, plain) = decrypt_audio_packet(&wire, &key).expect("decrypt PT=96");
            assert_eq!(hdr.payload_type, RTP_PAYLOAD_TYPE_AUDIO);
            assert_eq!(hdr.seq, INITIAL_RTP_SEQ + idx as u16);
            assert_eq!(
                hdr.timestamp,
                ALAC_SAMPLE_RATE.wrapping_add((idx as u32) * ALAC_SAMPLES_PER_FRAME)
            );
            let decoded = decode_alac_apple_verbatim(&plain).expect("decode verbatim ALAC");
            assert_eq!(decoded, af.payload);
            expected_pcms.push(af.payload);
        }

        // NACK for seq 2 must retransmit the exact PT=96 packet with [0x80, 0xD6, seq_hi, seq_lo] prefix
        let nack = [
            0x80u8,
            RTP_PAYLOAD_TYPE_NACK,
            0x00,
            0x02,
            0x00,
            0x01,
            0x00,
            0x00,
        ];
        let resends = framer.handle_nack_datagram_at(1_000_000_000, &nack);
        assert_eq!(resends.len(), 1);
        assert_eq!(
            &resends[0][..4],
            &[0x80, RTP_PAYLOAD_TYPE_RESEND, 0x00, 0x02]
        );
        let (re_hdr, re_plain) =
            decrypt_audio_packet(&resends[0][4..], &key).expect("decrypt NACK PT=96");
        assert_eq!(re_hdr.payload_type, RTP_PAYLOAD_TYPE_AUDIO);
        assert_eq!(re_hdr.seq, 2);
        let re_decoded = decode_alac_apple_verbatim(&re_plain).expect("decode NACK ALAC");
        assert_eq!(re_decoded, expected_pcms[1]);
    }

    #[test]
    fn test_apple_rtcp_0xd5_nack_offset_and_legacy_compat() {
        let key = [0x6Bu8; 32];
        let mut framer =
            AudioFramer::with_format(&key, false, RealtimeAudioFormat::Alac44kHz16BitStereo)
                .with_redundant_audio(false);
        let payload = vec![0x42u8; 64];
        for _ in 0..90 {
            framer
                .frame_alac_payload(&payload)
                .expect("populate seq 1..=90");
        }

        // Exact 8-byte RTCP 0xD5 Retransmit Request sent by real Apple TV (AirTunes/1005.13.2):
        //   [0x80, 0xD5, 0x00, 0x01 (rtcp_len=1), 0x00, 0x51 (seq=81), 0x00, 0x01 (count=1)]
        let apple_nack_single = [
            0x80u8,
            RTP_PAYLOAD_TYPE_NACK,
            0x00,
            0x01,
            0x00,
            0x51,
            0x00,
            0x01,
        ];
        let resends = framer.handle_nack_datagram_at(1_000_000_000, &apple_nack_single);
        assert_eq!(
            resends.len(),
            1,
            "Apple RTCP 0xD5 must retransmit exactly 1 packet (not count=81)"
        );
        assert_eq!(
            &resends[0][..4],
            &[0x80, RTP_PAYLOAD_TYPE_RESEND, 0x00, 0x51]
        );
        let (hdr, _) = decrypt_audio_packet(&resends[0][4..], &key).expect("decrypt seq 81");
        assert_eq!(hdr.seq, 81);

        // Multi-packet Apple RTCP 0xD5 for seq 80..=82 (count=3)
        let apple_nack_multi = [
            0x80u8,
            RTP_PAYLOAD_TYPE_NACK,
            0x00,
            0x01,
            0x00,
            0x50,
            0x00,
            0x03,
        ];
        let resends_multi = framer.handle_nack_datagram_at(1_001_000_000, &apple_nack_multi);
        assert_eq!(resends_multi.len(), 3);
        let seqs: Vec<u16> = resends_multi
            .iter()
            .map(|r| u16::from_be_bytes([r[2], r[3]]))
            .collect();
        assert_eq!(seqs, vec![80, 81, 82]);

        // Legacy synthetic fixture `[0x80, 0xD5, seq_hi, seq_lo, cnt_hi, cnt_lo, 0x00, 0x00]` still works
        let legacy_nack = [
            0x80u8,
            RTP_PAYLOAD_TYPE_NACK,
            0x00,
            0x05,
            0x00,
            0x01,
            0x00,
            0x00,
        ];
        let resends_legacy = framer.handle_nack_datagram_at(1_002_000_000, &legacy_nack);
        assert_eq!(resends_legacy.len(), 1);
        assert_eq!(
            &resends_legacy[0][..4],
            &[0x80, RTP_PAYLOAD_TYPE_RESEND, 0x00, 0x05]
        );
    }

    #[test]
    fn test_audio_framer_and_ring_buffer_zeroize_on_resync_and_drop() {
        let key = [0x99u8; 32];
        let mut framer =
            AudioFramer::with_format(&key, false, RealtimeAudioFormat::Alac44kHz16BitStereo);
        let payload = vec![0x5Au8; 64];
        for _ in 0..4 {
            framer
                .frame_alac_payload(&payload)
                .expect("frame red payload");
        }
        assert!(!framer.red_history.is_empty());
        assert!(framer.ring_buffer().get(INITIAL_RTP_SEQ).is_some());

        // `resync_rtp_timestamp` scrubs and empties the RED history buffer.
        framer.resync_rtp_timestamp(999_000);
        assert!(framer.red_history.is_empty());
        assert_eq!(framer.current_rtp_timestamp(), 999_000);

        // Overwriting every slot in the 512-packet ring evicts and scrubs old packets cleanly.
        for _ in 0..(RTP_HISTORY_CAPACITY + 2) {
            framer
                .frame_alac_payload(&payload)
                .expect("wrap ring buffer");
        }
        assert!(framer.ring_buffer().get(INITIAL_RTP_SEQ).is_none());

        // Explicit drop exercises `Drop` zeroization on both `AudioFramer` and `RetransmitRingBuffer`.
        drop(framer);
    }
}
