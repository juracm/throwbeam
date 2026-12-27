// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! AirPlay 2 screen mirroring (`streamType = 110`): Annex-B to AVCC conversion, 128-byte packet
//! headers, HAP/AES-CTR cipher probing, and synthetic H.264 test-pattern generation.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes::Aes128;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::airplay2::hap::hkdf_sha512_32;
use crate::airplay2::ptp::TimingClock;
use crate::error::CoreError;
use crate::sans_io::{
    ChannelId, ProtocolInput, ProtocolOutput, RngSource, SansIoProtocol, TimestampNs,
};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

/// Fixed wire size of the AirPlay 2 screen mirroring (`streamType = 110`) packet header.
pub const VIDEO_HEADER_SIZE: usize = 128;
/// Payload type `0x00`: encrypted AVCC H.264 VCL frame.
pub const PAYLOAD_TYPE_VIDEO: u8 = 0x00;
/// Payload type `0x01`: unencrypted ISO/IEC 14496-15 `avcC` decoder configuration record.
pub const PAYLOAD_TYPE_CODEC_DATA: u8 = 0x01;
/// Payload type `0x02`: zero-length keepalive heartbeat.
pub const PAYLOAD_TYPE_HEARTBEAT: u8 = 0x02;

/// Frame flag `0x00`: non-IDR (P/B-slice or non-video packet).
pub const FRAME_FLAG_NON_IDR: u8 = 0x00;
/// Frame flag `0x10`: Instantaneous Decoder Refresh (IDR) keyframe.
pub const FRAME_FLAG_IDR: u8 = 0x10;

/// Safety cap (`16 MB`) preventing malformed or runaway video payloads.
pub const MAX_VIDEO_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;
/// Mandatory 4-byte Apple TV trailer appended to `avcC` CodecData (`0x01`) payloads.
pub const APPLE_TV_AVCC_TRAILER: [u8; 4] = [0x02, 0x00, 0x00, 0x00];

/// 128-byte Little-Endian `APScreenProtocolHeader` framing every `streamType = 110` packet.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ApScreenProtocolHeader {
    pub payload_size: u32,
    pub payload_type: u8,
    pub frame_flags: u8,
    pub payload_options: u16,
    pub network_time: u64,
    pub canvas_width: f32,
    pub canvas_height: f32,
    pub timeline_id: u64,
    pub source_width: f32,
    pub source_height: f32,
}

impl ApScreenProtocolHeader {
    /// Serializes the 128-byte header in the exact `PackAppleTV` wire layout verified on `tvOS 27.2`.
    pub fn pack_apple_tv(&self) -> [u8; VIDEO_HEADER_SIZE] {
        let mut buf = [0u8; VIDEO_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.payload_size.to_le_bytes());
        buf[4] = self.payload_type;

        match self.payload_type {
            PAYLOAD_TYPE_CODEC_DATA => {
                // CodecData (0x01): bytes [4..8] = 01 00 16 01
                buf[5] = 0x00;
                buf[6] = 0x16;
                buf[7] = 0x01;
                buf[8..16].copy_from_slice(&self.network_time.to_le_bytes());

                let w = if self.source_width > 0.0 {
                    self.source_width
                } else {
                    self.canvas_width
                };
                let h = if self.source_height > 0.0 {
                    self.source_height
                } else {
                    self.canvas_height
                };
                let w_bytes = w.to_bits().to_le_bytes();
                let h_bytes = h.to_bits().to_le_bytes();

                buf[16..20].copy_from_slice(&w_bytes);
                buf[20..24].copy_from_slice(&h_bytes);
                buf[40..44].copy_from_slice(&w_bytes);
                buf[44..48].copy_from_slice(&h_bytes);
                buf[56..60].copy_from_slice(&w_bytes);
                buf[60..64].copy_from_slice(&h_bytes);
            }
            PAYLOAD_TYPE_HEARTBEAT => {
                // Heartbeat (0x02): bytes [4..8] = 02 00 1e 00
                buf[5] = 0x00;
                buf[6] = 0x1E;
                buf[7] = 0x00;
                buf[8..16].copy_from_slice(&self.network_time.to_le_bytes());
                if self.timeline_id != 0 {
                    buf[40..48].copy_from_slice(&self.timeline_id.to_le_bytes());
                }
            }
            _ => {
                // Video VCL frame (0x00): byte [5] = 0x10 (IDR) or 0x00 (Non-IDR)
                buf[5] = self.frame_flags;
                buf[6] = 0x00;
                buf[7] = 0x00;
                buf[8..16].copy_from_slice(&self.network_time.to_le_bytes());
                if self.timeline_id != 0 {
                    buf[40..48].copy_from_slice(&self.timeline_id.to_le_bytes());
                }
            }
        }

        buf
    }

    /// Unpacks a 128-byte wire header.
    pub fn unpack(data: &[u8]) -> Result<Self, CoreError> {
        if data.len() < VIDEO_HEADER_SIZE {
            return Err(CoreError::ProtocolParse(format!(
                "video header too short: {} bytes (expected {VIDEO_HEADER_SIZE})",
                data.len()
            )));
        }
        let payload_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if (payload_size as usize) > MAX_VIDEO_FRAME_PAYLOAD {
            return Err(CoreError::ProtocolParse(format!(
                "video payload size {payload_size} exceeds maximum {MAX_VIDEO_FRAME_PAYLOAD}"
            )));
        }
        Ok(Self {
            payload_size,
            payload_type: data[4],
            frame_flags: data[5],
            payload_options: u16::from_le_bytes([data[6], data[7]]),
            network_time: u64::from_le_bytes([
                data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
            ]),
            canvas_width: f32::from_bits(u32::from_le_bytes([
                data[40], data[41], data[42], data[43],
            ])),
            canvas_height: f32::from_bits(u32::from_le_bytes([
                data[20], data[21], data[22], data[23],
            ])),
            timeline_id: u64::from_le_bytes([
                data[40], data[41], data[42], data[43], data[44], data[45], data[46], data[47],
            ]),
            source_width: f32::from_bits(u32::from_le_bytes([
                data[56], data[57], data[58], data[59],
            ])),
            source_height: f32::from_bits(u32::from_le_bytes([
                data[60], data[61], data[62], data[63],
            ])),
        })
    }
}

/// Cipher mode for `streamType = 110` video payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorCipherMode {
    /// Primary `tvOS 27.2` AirPlay 2 mode: HAP DataStream HKDF-SHA-512 ChaCha20-Poly1305
    /// using the 128-byte `PackAppleTV` header as AAD.
    HapDataStreamChaCha,
    /// Legacy/alternate AirPlay 2 mode: continuous AES-128-CTR with
    /// `SHA512("AirPlayStreamKey" || connID || secret[0..16])[0..16]`.
    Aes128CtrStreamKey16,
    /// Alternate AES-128-CTR using the full shared secret slice.
    Aes128CtrStreamKey32,
    /// Alternate AES-128-CTR using `SHA512(0^16 || secret)[0..16]` as intermediate key.
    Aes128CtrEaZero16,
    /// Unencrypted AVCC payload (for diagnostic or non-encrypted receivers).
    Unencrypted,
}

impl MirrorCipherMode {
    pub fn as_str(self) -> &'static str {
        match self {
            MirrorCipherMode::HapDataStreamChaCha => "chacha20-poly1305-hkdf",
            MirrorCipherMode::Aes128CtrStreamKey16 => "aes-ctr-streamkey16",
            MirrorCipherMode::Aes128CtrStreamKey32 => "aes-ctr-streamkey32",
            MirrorCipherMode::Aes128CtrEaZero16 => "aes-ctr-ea-zero16",
            MirrorCipherMode::Unencrypted => "unencrypted",
        }
    }
}

enum VideoCipherState {
    ChaCha {
        aead: ChaCha20Poly1305,
        frame_nonce: u64,
    },
    AesCtr {
        ctr: Box<Aes128Ctr>,
        frame_nonce: u64,
    },
    Unencrypted {
        frame_nonce: u64,
    },
}

/// Encrypts `streamType = 110` video access units and constructs the complete wire packet
/// (`[128B header] + [encrypted payload]`).
pub struct VideoEncryptor {
    mode: MirrorCipherMode,
    state: VideoCipherState,
}

impl VideoEncryptor {
    /// Initializes a `VideoEncryptor` from the session shared secret and 64-bit `videoConnID`.
    pub fn new(
        mode: MirrorCipherMode,
        shared_secret: &[u8],
        stream_conn_id: u64,
    ) -> Result<Self, CoreError> {
        if mode == MirrorCipherMode::Unencrypted {
            return Ok(Self {
                mode,
                state: VideoCipherState::Unencrypted { frame_nonce: 0 },
            });
        }
        if shared_secret.len() < 16 {
            return Err(CoreError::Crypto(format!(
                "video key material too short: {} bytes (minimum 16)",
                shared_secret.len()
            )));
        }

        let conn_id_str = stream_conn_id.to_string();

        match mode {
            MirrorCipherMode::HapDataStreamChaCha => {
                let salt = format!("DataStream-Salt{conn_id_str}");
                let mut chacha_key = hkdf_sha512_32(
                    shared_secret,
                    salt.as_bytes(),
                    b"DataStream-Output-Encryption-Key",
                )?;
                let aead = ChaCha20Poly1305::new(Key::from_slice(&chacha_key));
                chacha_key.zeroize();
                Ok(Self {
                    mode,
                    state: VideoCipherState::ChaCha {
                        aead,
                        frame_nonce: 0,
                    },
                })
            }
            MirrorCipherMode::Aes128CtrStreamKey16
            | MirrorCipherMode::Aes128CtrStreamKey32
            | MirrorCipherMode::Aes128CtrEaZero16 => {
                let mut key_material: Vec<u8> = match mode {
                    MirrorCipherMode::Aes128CtrStreamKey16 => shared_secret[..16].to_vec(),
                    MirrorCipherMode::Aes128CtrStreamKey32 => shared_secret.to_vec(),
                    MirrorCipherMode::Aes128CtrEaZero16 => {
                        let mut h = Sha512::new();
                        h.update([0u8; 16]);
                        h.update(shared_secret);
                        h.finalize()[..16].to_vec()
                    }
                    _ => unreachable!(),
                };

                let mut kh = Sha512::new();
                kh.update(b"AirPlayStreamKey");
                kh.update(conn_id_str.as_bytes());
                kh.update(&key_material);
                let mut k_digest = kh.finalize();

                let mut ivh = Sha512::new();
                ivh.update(b"AirPlayStreamIV");
                ivh.update(conn_id_str.as_bytes());
                ivh.update(&key_material);
                let mut iv_digest = ivh.finalize();
                key_material.zeroize();

                let mut aes_key = [0u8; 16];
                let mut aes_iv = [0u8; 16];
                aes_key.copy_from_slice(&k_digest[..16]);
                aes_iv.copy_from_slice(&iv_digest[..16]);
                k_digest.zeroize();
                iv_digest.zeroize();

                let ctr = Box::new(Aes128Ctr::new(&aes_key.into(), &aes_iv.into()));
                aes_key.zeroize();
                aes_iv.zeroize();
                Ok(Self {
                    mode,
                    state: VideoCipherState::AesCtr {
                        ctr,
                        frame_nonce: 0,
                    },
                })
            }
            MirrorCipherMode::Unencrypted => unreachable!(),
        }
    }

    pub fn mode(&self) -> MirrorCipherMode {
        self.mode
    }

    /// Encrypts `avcc_payload` and returns `[128-byte PackAppleTV header] || [ciphertext (+16B tag)]`.
    pub fn encrypt_frame(
        &mut self,
        header: &mut ApScreenProtocolHeader,
        avcc_payload: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let mut packet = Vec::new();
        self.encrypt_frame_into(header, avcc_payload, &mut packet)?;
        Ok(packet)
    }

    /// Encrypts `avcc_payload` directly in-place into `packet` (`[128B header] || [ciphertext (+16B tag)]`).
    #[inline]
    fn encrypt_frame_into(
        &mut self,
        header: &mut ApScreenProtocolHeader,
        avcc_payload: &[u8],
        packet: &mut Vec<u8>,
    ) -> Result<(), CoreError> {
        header.payload_type = PAYLOAD_TYPE_VIDEO;
        packet.clear();

        match &mut self.state {
            VideoCipherState::ChaCha { aead, frame_nonce } => {
                header.payload_size = (avcc_payload.len() + 16) as u32;
                let hdr_bytes = header.pack_apple_tv();

                let mut nonce = [0u8; 12];
                nonce[4..12].copy_from_slice(&frame_nonce.to_le_bytes());
                *frame_nonce = frame_nonce.wrapping_add(1);

                packet.reserve(VIDEO_HEADER_SIZE + avcc_payload.len() + 16);
                packet.extend_from_slice(&hdr_bytes);
                packet.extend_from_slice(avcc_payload);

                let tag = aead
                    .encrypt_in_place_detached(
                        Nonce::from_slice(&nonce),
                        &hdr_bytes,
                        &mut packet[VIDEO_HEADER_SIZE..],
                    )
                    .map_err(|_| {
                        CoreError::Crypto(
                            "DataStream ChaCha20-Poly1305 encryption failed".to_string(),
                        )
                    })?;
                packet.extend_from_slice(tag.as_slice());
                Ok(())
            }
            VideoCipherState::AesCtr { ctr, frame_nonce } => {
                header.payload_size = avcc_payload.len() as u32;
                let hdr_bytes = header.pack_apple_tv();

                packet.reserve(VIDEO_HEADER_SIZE + avcc_payload.len());
                packet.extend_from_slice(&hdr_bytes);
                packet.extend_from_slice(avcc_payload);
                ctr.apply_keystream(&mut packet[VIDEO_HEADER_SIZE..]);
                *frame_nonce = frame_nonce.wrapping_add(1);
                Ok(())
            }
            VideoCipherState::Unencrypted { frame_nonce } => {
                header.payload_size = avcc_payload.len() as u32;
                let hdr_bytes = header.pack_apple_tv();

                packet.reserve(VIDEO_HEADER_SIZE + avcc_payload.len());
                packet.extend_from_slice(&hdr_bytes);
                packet.extend_from_slice(avcc_payload);
                *frame_nonce = frame_nonce.wrapping_add(1);
                Ok(())
            }
        }
    }

    /// Decrypts a HAP DataStream ChaCha20-Poly1305 wire packet (used by tests and mock receivers).
    pub fn decrypt_chacha_frame(
        &self,
        packet: &[u8],
        frame_nonce: u64,
    ) -> Result<(ApScreenProtocolHeader, Vec<u8>), CoreError> {
        if packet.len() < VIDEO_HEADER_SIZE + 16 {
            return Err(CoreError::ProtocolParse(
                "encrypted video packet shorter than header + Poly1305 tag".to_string(),
            ));
        }
        let VideoCipherState::ChaCha { aead, .. } = &self.state else {
            return Err(CoreError::Unsupported(
                "decrypt_chacha_frame requires HapDataStreamChaCha mode".to_string(),
            ));
        };
        let hdr_bytes = &packet[..VIDEO_HEADER_SIZE];
        let header = ApScreenProtocolHeader::unpack(hdr_bytes)?;
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&frame_nonce.to_le_bytes());

        let plaintext = aead
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &packet[VIDEO_HEADER_SIZE..],
                    aad: hdr_bytes,
                },
            )
            .map_err(|_| {
                CoreError::Crypto("DataStream ChaCha20-Poly1305 decryption failed".to_string())
            })?;
        Ok((header, plaintext))
    }
}

/// Returns `true` when ISO/IEC 14496-15 §5.3.3.1.2 requires the 4-byte chroma/bit-depth
/// extension inside `AVCDecoderConfigurationRecord`.
#[inline]
fn avcc_profile_requires_chroma_ext(profile_idc: u8) -> bool {
    matches!(
        profile_idc,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    )
}

/// Constructs an ISO/IEC 14496-15 `avcC` decoder configuration record from active SPS and PPS NALUs.
///
/// Includes the mandatory ISO/IEC 14496-15 §5.3.3.1.2 4-byte `[0xFD, 0xF8, 0xF8, 0x00]` 4:2:0
/// 8-bit extension whenever `profile_idc` is High/Extended (`100`, etc.), and when
/// `append_apple_tv_trailer` is `true`, appends the mandatory 4-byte `02 00 00 00` trailer
/// required by Apple TV AirTunes receivers.
pub fn build_avcc_record(sps: &[u8], pps: &[u8], append_apple_tv_trailer: bool) -> Vec<u8> {
    let profile_idc = sps.get(1).copied().unwrap_or(0x42);
    let high_ext = if avcc_profile_requires_chroma_ext(profile_idc) {
        4
    } else {
        0
    };
    let extra = if append_apple_tv_trailer { 4 } else { 0 };
    let mut record = Vec::with_capacity(6 + 2 + sps.len() + 1 + 2 + pps.len() + high_ext + extra);
    record.push(0x01); // configurationVersion = 1
    record.push(profile_idc); // AVCProfileIndication
    record.push(sps.get(2).copied().unwrap_or(0xC0)); // profile_compatibility
    record.push(sps.get(3).copied().unwrap_or(0x1F)); // AVCLevelIndication
    record.push(0xFF); // lengthSizeMinusOne = 3 (4-byte NALU lengths)
    record.push(0xE1); // numOfSequenceParameterSets = 1
    record.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    record.extend_from_slice(sps);
    record.push(0x01); // numOfPictureParameterSets = 1
    record.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    record.extend_from_slice(pps);
    if high_ext > 0 {
        record.extend_from_slice(&[0xFD, 0xF8, 0xF8, 0x00]);
    }
    if append_apple_tv_trailer {
        record.extend_from_slice(&APPLE_TV_AVCC_TRAILER);
    }
    record
}

/// Packs one or more raw H.264 NAL units into a 4-byte Big-Endian length-prefixed AVCC access unit.
pub fn pack_avcc_access_unit(nalus: &[&[u8]]) -> Vec<u8> {
    let total: usize = nalus
        .iter()
        .filter(|n| !n.is_empty())
        .map(|n| 4 + n.len())
        .sum();
    let mut out = Vec::with_capacity(total);
    for nalu in nalus {
        if nalu.is_empty() {
            continue;
        }
        out.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
        out.extend_from_slice(nalu);
    }
    out
}

/// Result of converting an Annex-B elementary byte stream into an AVCC access unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertedAccessUnit {
    pub avcc_payload: Vec<u8>,
    pub is_idr: bool,
    pub sps: Option<Vec<u8>>,
    pub pps: Option<Vec<u8>>,
}

/// Returns `true` if `payload` is a structurally valid ISO/IEC 14496-15 4-byte Big-Endian
/// length-prefixed AVCC access unit whose NAL units contain no unescaped Annex-B start codes.
///
/// Crucially distinguishes `256..=511`-byte AVCC NALUs (`[0x00, 0x00, 0x01, LL, nal_hdr, ...]`)
/// from 3-byte Annex-B start-code streams (`[0x00, 0x00, 0x01, nal_hdr, rbsp...]`).
pub fn is_valid_avcc_access_unit(payload: &[u8]) -> bool {
    if payload.len() < 6 {
        return false;
    }
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < payload.len() {
        if pos + 4 > payload.len() {
            return false;
        }
        let nalu_len = u32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]) as usize;
        if nalu_len < 2 || pos + 4 + nalu_len > payload.len() {
            return false;
        }
        let nalu = &payload[pos + 4..pos + 4 + nalu_len];
        let hdr = nalu[0];
        if (hdr & 0x80) != 0 {
            return false;
        }
        let nal_type = hdr & 0x1F;
        if nal_type == 0 || nal_type > 23 {
            return false;
        }
        if find_next_annex_b_start_code(nalu, 0).is_some() {
            return false;
        }
        pos += 4 + nalu_len;
        count += 1;
    }
    count > 0 && pos == payload.len()
}

/// Strips Annex-B start codes (`00 00 01` / `00 00 00 01`), extracts SPS (`7`) and PPS (`8`),
/// and emits a 4-byte BE AVCC access unit containing strictly VCL slice NALUs (`1..=5`).
pub fn convert_annex_b_to_avcc(annex_b: &[u8]) -> Result<ConvertedAccessUnit, CoreError> {
    let nalus = split_annex_b_nalus(annex_b);
    if nalus.is_empty() {
        return Err(CoreError::ProtocolParse(
            "no Annex-B start code found in H.264 buffer".to_string(),
        ));
    }
    let mut is_idr = false;
    let mut sps = None;
    let mut pps = None;
    let mut avcc = Vec::with_capacity(annex_b.len() + nalus.len() * 4);

    for nalu in nalus {
        if nalu.is_empty() {
            continue;
        }
        match nalu[0] & 0x1F {
            1..=4 => {
                avcc.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
                avcc.extend_from_slice(nalu);
            }
            5 => {
                is_idr = true;
                avcc.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
                avcc.extend_from_slice(nalu);
            }
            7 => sps = Some(nalu.to_vec()),
            8 => pps = Some(nalu.to_vec()),
            _ => {}
        }
    }

    if avcc.is_empty() {
        return Err(CoreError::ProtocolParse(
            "no H.264 VCL slice NAL units remained after stripping non-VCL NALUs".to_string(),
        ));
    }

    Ok(ConvertedAccessUnit {
        avcc_payload: avcc,
        is_idr,
        sps,
        pps,
    })
}

#[inline]
fn find_next_annex_b_start_code(data: &[u8], min_start: usize) -> Option<(usize, usize)> {
    let len = data.len();
    let mut pos = min_start.checked_add(2)?;
    if pos >= len {
        return None;
    }

    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;

    while pos + 8 <= len {
        let word = u64::from_le_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]);
        let x = word ^ LO;
        let mut mask = x.wrapping_sub(LO) & !x & HI;
        while mask != 0 {
            let byte_off = (mask.trailing_zeros() >> 3) as usize;
            let one_pos = pos + byte_off;
            if data[one_pos] == 1 && data[one_pos - 1] == 0 && data[one_pos - 2] == 0 {
                if one_pos >= min_start + 3 && data[one_pos - 3] == 0 {
                    return Some((one_pos - 3, 4));
                }
                return Some((one_pos - 2, 3));
            }
            mask &= mask - 1;
        }
        pos += 8;
    }

    while pos < len {
        if data[pos] == 1 && data[pos - 1] == 0 && data[pos - 2] == 0 {
            if pos >= min_start + 3 && data[pos - 3] == 0 {
                return Some((pos - 3, 4));
            }
            return Some((pos - 2, 3));
        }
        pos += 1;
    }

    None
}

/// Splits an Annex-B byte stream into raw NALU slices with start codes removed.
pub fn split_annex_b_nalus(data: &[u8]) -> Vec<&[u8]> {
    let mut positions: Vec<(usize, usize)> = Vec::with_capacity(4);
    let mut cursor = 0usize;
    while let Some((sc_pos, sc_len)) = find_next_annex_b_start_code(data, cursor) {
        positions.push((sc_pos, sc_len));
        cursor = sc_pos + sc_len;
    }

    let mut nalus = Vec::with_capacity(positions.len());
    for idx in 0..positions.len() {
        let start = positions[idx].0 + positions[idx].1;
        let end = if idx + 1 < positions.len() {
            positions[idx + 1].0
        } else {
            data.len()
        };
        let mut slice = &data[start..end];
        while slice.last() == Some(&0) {
            slice = &slice[..slice.len() - 1];
        }
        if !slice.is_empty() {
            nalus.push(slice);
        }
    }
    nalus
}

/// Applies low-latency WMM Video QoS socket tuning to the TCP `videoDataPort` stream:
/// - `TCP_NODELAY = 1`
/// - `SO_KEEPALIVE = 1` (`TCP_KEEPIDLE = 15`, `TCP_KEEPINTVL = 5`, `TCP_KEEPCNT = 3` on Linux)
/// - `TCP_QUICKACK = 1` (Linux)
/// - `SO_SNDBUF = 262144` (256 KB)
/// - `IP_TOS = 0x88` (DSCP AF41 = 34 -> Wi-Fi WMM `AC_VI` Video hardware queue)
pub fn configure_video_qos_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let tos: libc::c_int = 0x88;
        let sndbuf: libc::c_int = 256 * 1024;
        let keepalive: libc::c_int = 1;
        let is_v6 = stream.local_addr().is_ok_and(|a| a.is_ipv6());
        // SAFETY: `fd` is borrowed from live `stream` (`&TcpStream`), and every `setsockopt`
        // option value pointer refers to a stack-allocated `libc::c_int` with exact length
        // `size_of::<libc::c_int>()`.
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
                (&sndbuf as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                (&keepalive as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            #[cfg(target_os = "linux")]
            {
                let quickack: libc::c_int = 1;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_QUICKACK,
                    (&quickack as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let notsent_lowat: libc::c_int = 131_072;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_NOTSENT_LOWAT,
                    (&notsent_lowat as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let keepidle: libc::c_int = 15;
                let keepintvl: libc::c_int = 5;
                let keepcnt: libc::c_int = 3;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPIDLE,
                    (&keepidle as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPINTVL,
                    (&keepintvl as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPCNT,
                    (&keepcnt as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }
}

/// Live telemetry counters for [`VideoSender`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VideoSenderStats {
    pub frames_sent: u64,
    pub keyframes_sent: u64,
    pub bytes_sent: u64,
    pub heartbeats_sent: u64,
    pub avg_write_latency_us: u64,
}

/// Active TCP `streamType = 110` video stream transport.
pub struct VideoSender {
    stream: TcpStream,
    encryptor: VideoEncryptor,
    clock: Arc<TimingClock>,
    display_width: f32,
    display_height: f32,
    source_width: f32,
    source_height: f32,
    first_frame_sent: bool,
    last_video_ntp: u64,
    last_video_ntp_anchored: bool,
    pending_codec_ntp: Option<(Instant, u64)>,
    stats: VideoSenderStats,
    tx_buf: Vec<u8>,
}

impl Drop for VideoSender {
    fn drop(&mut self) {
        self.tx_buf.zeroize();
    }
}

impl VideoSender {
    /// Connects to the receiver's TCP `videoDataPort` with WMM Video QoS (`IP_TOS = 0x88`) and
    /// `TCP_NODELAY = 1`.
    pub fn connect(
        addr: SocketAddr,
        mode: MirrorCipherMode,
        shared_secret: &[u8],
        stream_conn_id: u64,
        clock: Arc<TimingClock>,
        source_width: f32,
        source_height: f32,
    ) -> Result<Self, CoreError> {
        let encryptor = VideoEncryptor::new(mode, shared_secret, stream_conn_id)?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        configure_video_qos_tcp(&stream);
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        let anchored = clock.is_anchored() && !clock.is_sender_master();

        Ok(Self {
            stream,
            encryptor,
            clock,
            display_width: 1920.0,
            display_height: 1080.0,
            source_width: if source_width > 0.0 {
                source_width
            } else {
                1920.0
            },
            source_height: if source_height > 0.0 {
                source_height
            } else {
                1080.0
            },
            first_frame_sent: false,
            last_video_ntp: 0,
            last_video_ntp_anchored: anchored,
            pending_codec_ntp: None,
            stats: VideoSenderStats::default(),
            tx_buf: Vec::with_capacity(64 * 1024),
        })
    }

    #[inline]
    fn sync_video_ntp_domain(&mut self) {
        let anchored = self.clock.is_anchored() && !self.clock.is_sender_master();
        if anchored != self.last_video_ntp_anchored {
            self.last_video_ntp = 0;
            self.pending_codec_ntp = None;
            self.last_video_ntp_anchored = anchored;
        }
    }

    pub fn cipher_mode(&self) -> MirrorCipherMode {
        self.encryptor.mode()
    }

    pub fn stats(&self) -> VideoSenderStats {
        self.stats
    }

    pub fn set_source_dimensions(&mut self, width: f32, height: f32) {
        if width > 0.0 {
            self.source_width = width;
        }
        if height > 0.0 {
            self.source_height = height;
        }
    }

    /// Sends an unencrypted `0x01` (`CodecData`) packet containing the ISO/IEC 14496-15 `avcC` record
    /// (ensuring the mandatory 4-byte `02 00 00 00` Apple TV trailer is present).
    pub fn send_codec_data(&mut self, avcc_record: &[u8]) -> Result<(), CoreError> {
        if avcc_record.len() > MAX_VIDEO_FRAME_PAYLOAD {
            return Err(CoreError::InvalidArgument(format!(
                "CodecData length {} exceeds maximum {MAX_VIDEO_FRAME_PAYLOAD}",
                avcc_record.len()
            )));
        }

        let needs_trailer = !avcc_record.ends_with(&APPLE_TV_AVCC_TRAILER);
        let payload_len = avcc_record.len()
            + if needs_trailer {
                APPLE_TV_AVCC_TRAILER.len()
            } else {
                0
            };

        self.sync_video_ntp_domain();
        let raw_ntp = self.clock.now_video_ntp_compact();
        let codec_ntp = if raw_ntp <= self.last_video_ntp {
            self.last_video_ntp.saturating_add(1)
        } else {
            raw_ntp
        };

        let header = ApScreenProtocolHeader {
            payload_size: payload_len as u32,
            payload_type: PAYLOAD_TYPE_CODEC_DATA,
            frame_flags: FRAME_FLAG_NON_IDR,
            payload_options: 0x0116,
            network_time: codec_ntp,
            canvas_width: self.display_width,
            canvas_height: self.display_height,
            timeline_id: self.clock.timeline_id(),
            source_width: self.source_width,
            source_height: self.source_height,
        };

        self.tx_buf.clear();
        self.tx_buf.reserve(VIDEO_HEADER_SIZE + payload_len);
        self.tx_buf.extend_from_slice(&header.pack_apple_tv());
        self.tx_buf.extend_from_slice(avcc_record);
        if needs_trailer {
            self.tx_buf.extend_from_slice(&APPLE_TV_AVCC_TRAILER);
        }

        self.stream.write_all(&self.tx_buf)?;
        self.pending_codec_ntp = Some((Instant::now(), codec_ntp));
        self.stats.bytes_sent += self.tx_buf.len() as u64;
        Ok(())
    }

    /// Encrypts and transmits an AVCC H.264 access unit (`0x00`).
    ///
    /// Enforces that the initial video frame of a session is an IDR keyframe.
    pub fn send_frame(
        &mut self,
        avcc_au: &[u8],
        is_idr: bool,
        pts_override: Option<u64>,
    ) -> Result<(), CoreError> {
        if !self.first_frame_sent && !is_idr {
            return Err(CoreError::InvalidArgument(
                "initial streamType=110 video frame must be an IDR keyframe".to_string(),
            ));
        }
        if avcc_au.len() > MAX_VIDEO_FRAME_PAYLOAD {
            return Err(CoreError::InvalidArgument(format!(
                "video frame size {} exceeds maximum {MAX_VIDEO_FRAME_PAYLOAD}",
                avcc_au.len()
            )));
        }

        self.sync_video_ntp_domain();
        let pts = match pts_override {
            Some(explicit_pts) => {
                self.pending_codec_ntp = None;
                explicit_pts
            }
            None => {
                if is_idr {
                    let paired = self.pending_codec_ntp.take().and_then(|(ts, codec_ntp)| {
                        (ts.elapsed() <= Duration::from_nanos(CODEC_DATA_PAIRING_WINDOW_NS))
                            .then_some(codec_ntp)
                    });
                    if let Some(codec_ntp) = paired {
                        codec_ntp
                    } else {
                        let raw = self.clock.now_video_ntp_compact();
                        if raw <= self.last_video_ntp {
                            self.last_video_ntp.saturating_add(1)
                        } else {
                            raw
                        }
                    }
                } else {
                    self.pending_codec_ntp = None;
                    let raw = self.clock.now_video_ntp_compact();
                    if raw <= self.last_video_ntp {
                        self.last_video_ntp.saturating_add(1)
                    } else {
                        raw
                    }
                }
            }
        };
        let mut header = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: PAYLOAD_TYPE_VIDEO,
            frame_flags: if is_idr {
                FRAME_FLAG_IDR
            } else {
                FRAME_FLAG_NON_IDR
            },
            payload_options: 0,
            network_time: pts,
            canvas_width: self.display_width,
            canvas_height: self.display_height,
            timeline_id: self.clock.timeline_id(),
            source_width: self.source_width,
            source_height: self.source_height,
        };

        self.encryptor
            .encrypt_frame_into(&mut header, avcc_au, &mut self.tx_buf)?;
        let t0 = Instant::now();
        self.stream.write_all(&self.tx_buf)?;
        let write_us = t0.elapsed().as_micros() as u64;

        if self.stats.avg_write_latency_us == 0 {
            self.stats.avg_write_latency_us = write_us;
        } else {
            self.stats.avg_write_latency_us = (self.stats.avg_write_latency_us * 7 + write_us) / 8;
        }

        self.last_video_ntp = self.last_video_ntp.max(pts);
        self.first_frame_sent = true;
        self.stats.frames_sent += 1;
        if is_idr {
            self.stats.keyframes_sent += 1;
        }
        self.stats.bytes_sent += self.tx_buf.len() as u64;
        Ok(())
    }

    /// Sends a zero-length `0x02` video keepalive heartbeat packet.
    pub fn send_heartbeat(&mut self) -> Result<(), CoreError> {
        let header = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: PAYLOAD_TYPE_HEARTBEAT,
            frame_flags: FRAME_FLAG_NON_IDR,
            payload_options: 0x001E,
            network_time: self.clock.now_video_ntp_compact(),
            canvas_width: self.display_width,
            canvas_height: self.display_height,
            timeline_id: self.clock.timeline_id(),
            source_width: self.source_width,
            source_height: self.source_height,
        };
        let hdr = header.pack_apple_tv();
        self.stream.write_all(&hdr)?;
        self.stats.heartbeats_sent += 1;
        self.stats.bytes_sent += hdr.len() as u64;
        Ok(())
    }

    /// Probes whether the receiver kept `videoDataPort` open after accepting `CodecData` + IDR frame.
    ///
    /// Returns `Ok(())` if the socket remained open (read timed out without EOF/RST), or `Err`
    /// if the receiver closed or reset the TCP connection (indicating a cipher mismatch).
    pub fn check_alive(&mut self, wait: Duration) -> Result<(), CoreError> {
        self.stream.set_read_timeout(Some(wait))?;
        let mut probe = [0u8; 1];
        let res = match self.stream.read(&mut probe) {
            Ok(0) => Err(CoreError::Network(
                "receiver closed videoDataPort (EOF)".to_string(),
            )),
            Ok(_) => Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(())
            }
            Err(e) => Err(CoreError::Network(format!(
                "receiver reset videoDataPort: {e}"
            ))),
        };
        let _ = self.stream.set_read_timeout(None);
        res
    }
}

/// Bounded probe window (`120 ms` in nanoseconds) during which the receiver must keep
/// `videoDataPort` open after receiving probe `CodecData` (`0x01`) + probe IDR (`0x00`)
/// to confirm that the candidate [`MirrorCipherMode`] was accepted.
pub const VIDEO_CIPHER_PROBE_TIMEOUT_NS: TimestampNs = 120_000_000;

/// Maximum session-time window (`500 ms` in nanoseconds) within which a cached `0x01` `CodecData`
/// `network_time` is paired onto the immediately following `IDR` (`0x00 0x10`) frame, preventing
/// an orphaned `CodecData` call from stamping a much-later `IDR` seconds in the past.
pub const CODEC_DATA_PAIRING_WINDOW_NS: TimestampNs = 500_000_000;

/// Hardware-verified priority order for `streamType = 110` encrypted video cipher probing.
///
/// [`MirrorCipherMode::Unencrypted`] is intentionally excluded so an active LAN MitM injecting
/// forged TCP `RST`s on `videoDataPort` can never silently downgrade screen mirroring to plaintext.
/// Plaintext video is permitted only when explicitly requested via
/// `preferred_video_cipher = Some(MirrorCipherMode::Unencrypted)`.
pub const CIPHER_PROBE_ORDER: [MirrorCipherMode; 4] = [
    MirrorCipherMode::HapDataStreamChaCha,
    MirrorCipherMode::Aes128CtrStreamKey16,
    MirrorCipherMode::Aes128CtrEaZero16,
    MirrorCipherMode::Aes128CtrStreamKey32,
];

/// State of the `sans-I/O` [`VideoChannelMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoChannelState {
    Idle,
    Connecting {
        mode: MirrorCipherMode,
        data_port: u16,
    },
    Probing {
        mode: MirrorCipherMode,
        deadline_ns: TimestampNs,
    },
    NeedsRtspReprobe {
        next_mode: MirrorCipherMode,
    },
    Ready {
        mode: MirrorCipherMode,
    },
    Closed,
}

/// Maps a hardware capture `pts_ns` into the live `[now_ns - 500 ms, now_ns + 50 ms]` session
/// window, falling back to `now_ns` when `pts_ns == 0` or outside the window.
#[inline]
pub fn effective_video_ns(now_ns: TimestampNs, pts_ns: u64) -> TimestampNs {
    if pts_ns > 0
        && pts_ns <= now_ns.saturating_add(50_000_000)
        && now_ns.saturating_sub(pts_ns) <= 500_000_000
    {
        pts_ns
    } else {
        now_ns
    }
}

/// Pure `sans-I/O` `streamType = 110` screen mirroring video transport & cipher-probing state machine.
pub struct VideoChannelMachine {
    clock: Arc<TimingClock>,
    shared_secret: Vec<u8>,
    preferred_cipher: Option<MirrorCipherMode>,
    probe_index: usize,
    probe_failures: usize,
    state: VideoChannelState,
    encryptor: Option<VideoEncryptor>,
    display_width: f32,
    display_height: f32,
    source_width: f32,
    source_height: f32,
    first_frame_sent: bool,
    last_video_ntp: u64,
    last_video_ntp_anchored: bool,
    pending_codec_ntp: Option<(TimestampNs, u64)>,
    last_avcc: Option<Vec<u8>>,
    stats: VideoSenderStats,
    out_queue: VecDeque<ProtocolOutput>,
    reprobe_requested: bool,
    ready_notified: bool,
}

impl Drop for VideoChannelMachine {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
        if let Some(avcc) = self.last_avcc.as_mut() {
            avcc.zeroize();
        }
        self.encryptor = None;
    }
}

impl VideoChannelMachine {
    pub fn new(
        clock: Arc<TimingClock>,
        shared_secret: Vec<u8>,
        preferred_cipher: Option<MirrorCipherMode>,
        source_width: u32,
        source_height: u32,
    ) -> Self {
        let probe_index = preferred_cipher
            .and_then(|mode| CIPHER_PROBE_ORDER.iter().position(|&m| m == mode))
            .unwrap_or(0);
        Self {
            clock,
            shared_secret,
            preferred_cipher,
            probe_index,
            probe_failures: 0,
            state: VideoChannelState::Idle,
            encryptor: None,
            display_width: 1920.0,
            display_height: 1080.0,
            source_width: if source_width > 0 {
                source_width as f32
            } else {
                1920.0
            },
            source_height: if source_height > 0 {
                source_height as f32
            } else {
                1080.0
            },
            first_frame_sent: false,
            last_video_ntp: 0,
            last_video_ntp_anchored: false,
            pending_codec_ntp: None,
            last_avcc: None,
            stats: VideoSenderStats::default(),
            out_queue: VecDeque::new(),
            reprobe_requested: false,
            ready_notified: false,
        }
    }

    /// Maps a hardware capture `pts_ns` into the live `[now_ns - 500 ms, now_ns + 50 ms]` session
    /// window, falling back to `now_ns` when `pts_ns == 0` or outside the window.
    #[inline]
    pub fn effective_video_ns(now_ns: TimestampNs, pts_ns: u64) -> TimestampNs {
        effective_video_ns(now_ns, pts_ns)
    }

    pub fn state(&self) -> VideoChannelState {
        self.state
    }

    pub fn is_ready(&self) -> bool {
        matches!(self.state, VideoChannelState::Ready { .. })
    }

    pub fn active_cipher(&self) -> Option<MirrorCipherMode> {
        match self.state {
            VideoChannelState::Connecting { mode, .. }
            | VideoChannelState::Probing { mode, .. }
            | VideoChannelState::Ready { mode } => Some(mode),
            VideoChannelState::NeedsRtspReprobe { next_mode } => Some(next_mode),
            VideoChannelState::Idle | VideoChannelState::Closed => {
                self.encryptor.as_ref().map(VideoEncryptor::mode)
            }
        }
    }

    pub fn stats(&self) -> VideoSenderStats {
        self.stats
    }

    pub fn set_source_dimensions(&mut self, width: u32, height: u32) {
        if width > 0 {
            self.source_width = width as f32;
        }
        if height > 0 {
            self.source_height = height as f32;
        }
    }

    /// Takes a one-shot flag indicating that `TcpClosed` arrived during cipher probing and
    /// RTSP Phase 3 Video `SETUP` (`type = 110`) must be re-run with a fresh `videoConnID`.
    pub fn take_reprobe_requested(&mut self) -> bool {
        if self.reprobe_requested {
            self.reprobe_requested = false;
            true
        } else {
            false
        }
    }

    /// Takes a one-shot notification when cipher probing succeeds at the `120 ms` deadline
    /// and the channel transitions to [`VideoChannelState::Ready`].
    pub fn take_ready_notified(&mut self) -> Option<MirrorCipherMode> {
        if self.ready_notified {
            self.ready_notified = false;
            if let VideoChannelState::Ready { mode } = self.state {
                return Some(mode);
            }
        }
        None
    }

    /// Begins a TCP connection attempt and cipher probe against the receiver's `data_port`
    /// using `stream_conn_id` from RTSP Phase 3 Video `SETUP`.
    pub fn begin_attempt(&mut self, data_port: u16, stream_conn_id: u64) -> Result<(), CoreError> {
        let mode = self.preferred_cipher.unwrap_or_else(|| {
            CIPHER_PROBE_ORDER
                .get(self.probe_index)
                .copied()
                .unwrap_or(MirrorCipherMode::HapDataStreamChaCha)
        });
        let encryptor = VideoEncryptor::new(mode, &self.shared_secret, stream_conn_id)?;
        self.encryptor = Some(encryptor);
        self.first_frame_sent = false;
        self.last_video_ntp = 0;
        self.pending_codec_ntp = None;
        self.last_avcc = None;
        self.last_video_ntp_anchored = self.clock.is_anchored() && !self.clock.is_sender_master();
        self.reprobe_requested = false;
        self.ready_notified = false;
        self.state = VideoChannelState::Connecting { mode, data_port };
        self.out_queue.push_back(ProtocolOutput::ConnectTcp {
            channel: ChannelId::VideoTcp,
            port: data_port,
        });
        Ok(())
    }

    /// Frames an unencrypted `0x01` (`CodecData`) `avcC` configuration record into
    /// `ProtocolOutput::SendTcp { channel: ChannelId::VideoTcp, bytes }`.
    pub fn send_codec_data(
        &mut self,
        now_ns: TimestampNs,
        avcc_record: &[u8],
    ) -> Result<(), CoreError> {
        self.frame_codec_data_internal(now_ns, now_ns, avcc_record, true)
    }

    /// Frames an unencrypted `0x01` (`CodecData`) `avcC` configuration record stamped with the
    /// exact presentation timestamp resolved from `(now_ns, pts_ns)` (`[now_ns - 500 ms, now_ns + 50 ms]`
    /// window), caching `pending_codec_ntp` so the immediately following paired `IDR` frame carries
    /// the identical `network_time`.
    pub fn send_codec_data_for_pts(
        &mut self,
        now_ns: TimestampNs,
        pts_ns: u64,
        avcc_record: &[u8],
    ) -> Result<(), CoreError> {
        let effective_ns = Self::effective_video_ns(now_ns, pts_ns);
        self.frame_codec_data_internal(now_ns, effective_ns, avcc_record, true)
    }

    fn frame_codec_data_internal(
        &mut self,
        enqueue_now_ns: TimestampNs,
        effective_ns: TimestampNs,
        avcc_record: &[u8],
        remember_avcc: bool,
    ) -> Result<(), CoreError> {
        if avcc_record.len() > MAX_VIDEO_FRAME_PAYLOAD {
            return Err(CoreError::InvalidArgument(format!(
                "CodecData length {} exceeds maximum {MAX_VIDEO_FRAME_PAYLOAD}",
                avcc_record.len()
            )));
        }

        let needs_trailer = !avcc_record.ends_with(&APPLE_TV_AVCC_TRAILER);
        let payload_len = avcc_record.len()
            + if needs_trailer {
                APPLE_TV_AVCC_TRAILER.len()
            } else {
                0
            };

        self.sync_video_ntp_domain();
        let raw_ntp = self.clock.video_ntp_compact_for_pts(effective_ns);
        let codec_ntp = if raw_ntp <= self.last_video_ntp {
            self.last_video_ntp.saturating_add(1)
        } else {
            raw_ntp
        };
        self.pending_codec_ntp = Some((enqueue_now_ns, codec_ntp));

        let header = ApScreenProtocolHeader {
            payload_size: payload_len as u32,
            payload_type: PAYLOAD_TYPE_CODEC_DATA,
            frame_flags: FRAME_FLAG_NON_IDR,
            payload_options: 0x0116,
            network_time: codec_ntp,
            canvas_width: self.display_width,
            canvas_height: self.display_height,
            timeline_id: self.clock.timeline_id(),
            source_width: self.source_width,
            source_height: self.source_height,
        };

        let mut pkt = Vec::with_capacity(VIDEO_HEADER_SIZE + payload_len);
        pkt.extend_from_slice(&header.pack_apple_tv());
        pkt.extend_from_slice(avcc_record);
        if needs_trailer {
            pkt.extend_from_slice(&APPLE_TV_AVCC_TRAILER);
        }

        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(pkt.len() as u64);
        if remember_avcc {
            self.last_avcc = Some(pkt[VIDEO_HEADER_SIZE..].to_vec());
        }
        self.out_queue.push_back(ProtocolOutput::SendTcp {
            channel: ChannelId::VideoTcp,
            bytes: pkt,
        });
        Ok(())
    }

    /// Encrypts and frames an AVCC H.264 access unit (`0x00`) into
    /// `ProtocolOutput::SendTcp { channel: ChannelId::VideoTcp, bytes }`.
    pub fn send_avcc_frame(
        &mut self,
        now_ns: TimestampNs,
        avcc_au: &[u8],
        is_idr: bool,
        pts_override: Option<u64>,
    ) -> Result<(), CoreError> {
        self.frame_avcc_internal(now_ns, avcc_au, is_idr, pts_override, true)
    }

    fn frame_avcc_internal(
        &mut self,
        now_ns: TimestampNs,
        avcc_au: &[u8],
        is_idr: bool,
        pts_override: Option<u64>,
        count_media_frame: bool,
    ) -> Result<(), CoreError> {
        if !self.first_frame_sent && !is_idr {
            return Err(CoreError::InvalidArgument(
                "initial streamType=110 video frame must be an IDR keyframe".to_string(),
            ));
        }
        if avcc_au.len() > MAX_VIDEO_FRAME_PAYLOAD {
            return Err(CoreError::InvalidArgument(format!(
                "video frame size {} exceeds maximum {MAX_VIDEO_FRAME_PAYLOAD}",
                avcc_au.len()
            )));
        }
        if self.encryptor.is_none() {
            return Err(CoreError::Unsupported(
                "VideoChannelMachine encryptor is not initialized".to_string(),
            ));
        }

        self.sync_video_ntp_domain();
        let pts = match pts_override {
            Some(explicit_pts) => {
                self.pending_codec_ntp = None;
                explicit_pts
            }
            None => {
                if is_idr {
                    let paired =
                        self.pending_codec_ntp
                            .take()
                            .and_then(|(codec_now_ns, codec_ntp)| {
                                (now_ns.abs_diff(codec_now_ns) <= CODEC_DATA_PAIRING_WINDOW_NS)
                                    .then_some(codec_ntp)
                            });
                    if let Some(codec_ntp) = paired {
                        codec_ntp
                    } else {
                        let raw = self.clock.now_video_ntp_compact_at(now_ns);
                        if raw <= self.last_video_ntp {
                            self.last_video_ntp.saturating_add(1)
                        } else {
                            raw
                        }
                    }
                } else {
                    self.pending_codec_ntp = None;
                    let raw = self.clock.now_video_ntp_compact_at(now_ns);
                    if raw <= self.last_video_ntp {
                        self.last_video_ntp.saturating_add(1)
                    } else {
                        raw
                    }
                }
            }
        };
        let mut header = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: PAYLOAD_TYPE_VIDEO,
            frame_flags: if is_idr {
                FRAME_FLAG_IDR
            } else {
                FRAME_FLAG_NON_IDR
            },
            payload_options: 0,
            network_time: pts,
            canvas_width: self.display_width,
            canvas_height: self.display_height,
            timeline_id: self.clock.timeline_id(),
            source_width: self.source_width,
            source_height: self.source_height,
        };

        let encryptor = self.encryptor.as_mut().ok_or_else(|| {
            CoreError::Unsupported("VideoChannelMachine encryptor is not initialized".to_string())
        })?;
        let packet = encryptor.encrypt_frame(&mut header, avcc_au)?;

        self.last_video_ntp = self.last_video_ntp.max(pts);
        self.first_frame_sent = true;
        if count_media_frame {
            self.stats.frames_sent = self.stats.frames_sent.saturating_add(1);
            if is_idr {
                self.stats.keyframes_sent = self.stats.keyframes_sent.saturating_add(1);
            }
        }
        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(packet.len() as u64);
        self.out_queue.push_back(ProtocolOutput::SendTcp {
            channel: ChannelId::VideoTcp,
            bytes: packet,
        });
        Ok(())
    }

    /// Frames a zero-length `0x02` video keepalive heartbeat packet into
    /// `ProtocolOutput::SendTcp { channel: ChannelId::VideoTcp, bytes }`.
    pub fn send_heartbeat(&mut self, now_ns: TimestampNs) -> Result<(), CoreError> {
        let header = ApScreenProtocolHeader {
            payload_size: 0,
            payload_type: PAYLOAD_TYPE_HEARTBEAT,
            frame_flags: FRAME_FLAG_NON_IDR,
            payload_options: 0x001E,
            network_time: self.clock.now_video_ntp_compact_at(now_ns),
            canvas_width: self.display_width,
            canvas_height: self.display_height,
            timeline_id: self.clock.timeline_id(),
            source_width: self.source_width,
            source_height: self.source_height,
        };
        let hdr = header.pack_apple_tv();
        self.stats.heartbeats_sent = self.stats.heartbeats_sent.saturating_add(1);
        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(hdr.len() as u64);
        self.out_queue.push_back(ProtocolOutput::SendTcp {
            channel: ChannelId::VideoTcp,
            bytes: hdr.to_vec(),
        });
        Ok(())
    }

    #[inline]
    fn sync_video_ntp_domain(&mut self) {
        let anchored = self.clock.is_anchored() && !self.clock.is_sender_master();
        if anchored != self.last_video_ntp_anchored {
            self.last_video_ntp = 0;
            self.pending_codec_ntp = None;
            self.last_video_ntp_anchored = anchored;
        }
    }

    /// Resolves a monotonic Q32.32 `network_time` stamp from a hardware capture `pts_ns` when
    /// `pts_ns` lies in the live session window (`[now_ns - 500 ms, now_ns + 50 ms]`), falling
    /// back to `now_ns` for synthetic/unanchored callers (`pts_ns == 0`), and consuming any cached
    /// `pending_codec_ntp` for a paired `IDR` frame before advancing `last_video_ntp`.
    fn resolve_video_ntp(
        &mut self,
        now_ns: TimestampNs,
        pts_ns: u64,
        is_idr: bool,
    ) -> (TimestampNs, u64) {
        self.sync_video_ntp_domain();
        let effective_ns = Self::effective_video_ns(now_ns, pts_ns);
        if is_idr {
            if let Some((codec_now_ns, codec_ntp)) = self.pending_codec_ntp.take() {
                if now_ns.abs_diff(codec_now_ns) <= CODEC_DATA_PAIRING_WINDOW_NS {
                    self.last_video_ntp = self.last_video_ntp.max(codec_ntp);
                    return (effective_ns, codec_ntp);
                }
            }
        } else {
            self.pending_codec_ntp = None;
        }
        let raw = self.clock.video_ntp_compact_for_pts(effective_ns);
        let ntp = if raw <= self.last_video_ntp {
            self.last_video_ntp.saturating_add(1)
        } else {
            raw
        };
        self.last_video_ntp = ntp;
        (effective_ns, ntp)
    }

    /// Frames an encoded H.264 access unit (either Annex-B with start codes or length-prefixed AVCC).
    ///
    /// For Annex-B keyframes carrying in-band SPS and PPS NALUs (or a previously cached `avcC`),
    /// unconditionally emits a paired `0x01` `CodecData` record immediately before every IDR keyframe.
    pub fn send_video_payload(
        &mut self,
        now_ns: TimestampNs,
        payload: &[u8],
        is_keyframe: bool,
        pts_ns: u64,
        width: u32,
        height: u32,
    ) -> Result<(), CoreError> {
        if width > 0 && height > 0 {
            self.set_source_dimensions(width, height);
        }

        let effective_ns = Self::effective_video_ns(now_ns, pts_ns);
        let is_annex_b = !is_valid_avcc_access_unit(payload)
            && (payload.starts_with(&[0x00, 0x00, 0x01])
                || payload.starts_with(&[0x00, 0x00, 0x00, 0x01]));
        if is_annex_b {
            let converted = convert_annex_b_to_avcc(payload)?;
            let effective_idr = is_keyframe || converted.is_idr;
            if effective_idr {
                if let (Some(sps), Some(pps)) = (converted.sps.as_deref(), converted.pps.as_deref())
                {
                    let avcc = build_avcc_record(sps, pps, true);
                    self.send_codec_data_for_pts(now_ns, pts_ns, &avcc)?;
                } else if let Some(avcc) = self.last_avcc.clone() {
                    self.send_codec_data_for_pts(now_ns, pts_ns, &avcc)?;
                }
            }
            let (_, video_ntp) = self.resolve_video_ntp(now_ns, pts_ns, effective_idr);
            self.send_avcc_frame(
                effective_ns,
                &converted.avcc_payload,
                effective_idr,
                Some(video_ntp),
            )
        } else {
            let (_, video_ntp) = self.resolve_video_ntp(now_ns, pts_ns, is_keyframe);
            self.send_avcc_frame(effective_ns, payload, is_keyframe, Some(video_ntp))
        }
    }
}

impl SansIoProtocol for VideoChannelMachine {
    fn handle_input(
        &mut self,
        now_ns: TimestampNs,
        input: ProtocolInput<'_>,
        _rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        match input {
            ProtocolInput::TcpConnected {
                channel: ChannelId::VideoTcp,
                ..
            } => {
                if let VideoChannelState::Connecting { mode, .. } = self.state {
                    if self.preferred_cipher.is_some() {
                        // Fixed cipher mode: no probing, the channel is immediately usable.
                        self.state = VideoChannelState::Ready { mode };
                        self.ready_notified = true;
                        return Ok(());
                    }
                    let probe_frame = build_synthetic_h264_test_frame(
                        self.source_width as u32,
                        self.source_height as u32,
                        0,
                        SyntheticPatternStyle::CompactGrayI16x16,
                    );
                    self.frame_codec_data_internal(
                        now_ns,
                        now_ns,
                        &probe_frame.avcc_record(),
                        false,
                    )?;
                    self.frame_avcc_internal(
                        now_ns,
                        &probe_frame.avcc_idr_au(),
                        true,
                        None,
                        false,
                    )?;
                    self.state = VideoChannelState::Probing {
                        mode,
                        deadline_ns: now_ns.saturating_add(VIDEO_CIPHER_PROBE_TIMEOUT_NS),
                    };
                }
            }
            ProtocolInput::TcpClosed {
                channel: ChannelId::VideoTcp,
            } => {
                self.pending_codec_ntp = None;
                let probing = matches!(
                    self.state,
                    VideoChannelState::Probing { .. } | VideoChannelState::Connecting { .. }
                );
                if probing && self.preferred_cipher.is_none() {
                    self.probe_failures = self.probe_failures.saturating_add(1);
                    if self.probe_failures >= CIPHER_PROBE_ORDER.len() {
                        self.state = VideoChannelState::Closed;
                        return Err(CoreError::Network(
                            "receiver rejected every streamType=110 video cipher mode".to_string(),
                        ));
                    }
                    self.probe_index = (self.probe_index + 1) % CIPHER_PROBE_ORDER.len();
                    let next_mode = CIPHER_PROBE_ORDER[self.probe_index];
                    self.state = VideoChannelState::NeedsRtspReprobe { next_mode };
                    self.reprobe_requested = true;
                } else if !matches!(
                    self.state,
                    VideoChannelState::Idle | VideoChannelState::Closed
                ) {
                    self.state = VideoChannelState::Closed;
                    return Err(CoreError::Network(
                        "receiver closed streamType=110 videoDataPort".to_string(),
                    ));
                }
            }
            ProtocolInput::EnqueueVideoFrame {
                payload,
                is_keyframe,
                pts_ns,
                width,
                height,
            } => {
                if !self.is_ready() {
                    return Err(CoreError::Unsupported(
                        "VideoChannelMachine cannot enqueue frames before cipher probe completes"
                            .to_string(),
                    ));
                }
                self.send_video_payload(now_ns, payload, is_keyframe, pts_ns, width, height)?;
            }
            ProtocolInput::RequestTeardown
                if !matches!(
                    self.state,
                    VideoChannelState::Idle | VideoChannelState::Closed
                ) =>
            {
                self.pending_codec_ntp = None;
                self.out_queue.push_back(ProtocolOutput::CloseChannel {
                    channel: ChannelId::VideoTcp,
                });
                self.state = VideoChannelState::Closed;
            }
            _ => {}
        }
        Ok(())
    }

    fn poll_output(&mut self) -> Option<ProtocolOutput> {
        self.out_queue.pop_front()
    }

    fn poll_timeout(&self) -> Option<TimestampNs> {
        match self.state {
            VideoChannelState::Probing { deadline_ns, .. } => Some(deadline_ns),
            _ => None,
        }
    }

    fn handle_timeout(
        &mut self,
        now_ns: TimestampNs,
        _rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        if let VideoChannelState::Probing { mode, deadline_ns } = self.state {
            if now_ns >= deadline_ns {
                self.state = VideoChannelState::Ready { mode };
                self.ready_notified = true;
            }
        }
        Ok(())
    }
}

// ============================================================================
// Pure-Rust, Patent-Clean ISO/IEC 14496-10 H.264 Synthetic Test Pattern
// ============================================================================

/// Style of pure-Rust ISO/IEC 14496-10 Constrained Baseline synthetic H.264 test frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntheticPatternStyle {
    /// Animated SMPTE color bars with a moving scan indicator bar encoded via ISO/IEC 14496-10
    /// `I_PCM` (`mb_type = 25`) lossless macroblocks (zero DCT/patent math, pure YUV 4:2:0 pixels).
    AnimatedColorBarsIPcm,
    /// Ultra-compact CAVLC `I_16x16_2_0_0` (`mb_type = 3`) gray test card (~250 bytes/frame).
    CompactGrayI16x16,
}

/// Pure-Rust ISO/IEC 14496-10 Constrained Baseline H.264 synthetic frame bundle.
#[derive(Debug, Clone)]
pub struct SyntheticH264Frame {
    pub sps: Vec<u8>,
    pub pps: Vec<u8>,
    pub idr_nalu: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

impl SyntheticH264Frame {
    /// Returns the ISO/IEC 14496-15 `avcC` decoder configuration record with Apple TV trailer.
    pub fn avcc_record(&self) -> Vec<u8> {
        build_avcc_record(&self.sps, &self.pps, true)
    }

    /// Returns the AVCC length-prefixed IDR access unit ready for `VideoSender::send_frame`.
    pub fn avcc_idr_au(&self) -> Vec<u8> {
        pack_avcc_access_unit(&[&self.idr_nalu])
    }
}

struct BitPacker {
    buf: Vec<u8>,
    acc: u8,
    bit_count: u8,
}

impl BitPacker {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            acc: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn write_bit(&mut self, bit: u8) {
        self.acc = (self.acc << 1) | (bit & 1);
        self.bit_count += 1;
        if self.bit_count == 8 {
            self.buf.push(self.acc);
            self.acc = 0;
            self.bit_count = 0;
        }
    }

    fn write_bits(&mut self, val: u32, n: u8) {
        for i in (0..n).rev() {
            self.write_bit(((val >> i) & 1) as u8);
        }
    }

    fn write_ue(&mut self, val: u32) {
        let code_num = val + 1;
        let bits = 32 - code_num.leading_zeros() as u8;
        let leading_zeros = bits - 1;
        for _ in 0..leading_zeros {
            self.write_bit(0);
        }
        self.write_bits(code_num, bits);
    }

    fn write_se(&mut self, val: i32) {
        let code_num = if val <= 0 {
            (-2 * val) as u32
        } else {
            (2 * val - 1) as u32
        };
        self.write_ue(code_num);
    }

    fn byte_align_zero(&mut self) {
        while self.bit_count != 0 {
            self.write_bit(0);
        }
    }

    fn write_aligned_bytes(&mut self, bytes: &[u8]) {
        debug_assert_eq!(self.bit_count, 0);
        self.buf.extend_from_slice(bytes);
    }

    fn rbsp_trailing_bits(&mut self) {
        self.write_bit(1);
        self.byte_align_zero();
    }
}

/// Inserts H.264 `0x03` emulation prevention bytes after the 1-byte NAL header whenever
/// `0x00 0x00 {0x00, 0x01, 0x02, 0x03}` appears in the RBSP body.
fn rbsp_add_emulation_prevention(nalu: &[u8]) -> Vec<u8> {
    if nalu.len() <= 3 {
        return nalu.to_vec();
    }
    let mut out = Vec::with_capacity(nalu.len() + 32);
    out.push(nalu[0]);
    let mut zeros = 0u8;
    for &b in &nalu[1..] {
        if zeros == 2 && b <= 0x03 {
            out.push(0x03);
            zeros = 0;
        }
        out.push(b);
        if b == 0x00 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

/// Generates a 100% ISO/IEC 14496-10 Constrained Baseline H.264 synthetic test frame
/// (`SPS`, `PPS`, and `IDR` slice) in pure Rust with zero external codec dependencies.
///
/// Dimensions are rounded up to 16-pixel macroblock multiples (default `320x192` if zero).
pub fn build_synthetic_h264_test_frame(
    width: u32,
    height: u32,
    frame_idx: u32,
    style: SyntheticPatternStyle,
) -> SyntheticH264Frame {
    let mb_w = width.div_ceil(16).clamp(8, 120);
    let mb_h = height.div_ceil(16).clamp(6, 68);
    let aligned_w = mb_w * 16;
    let aligned_h = mb_h * 16;
    let crop_right =
        if width > 0 && width.is_multiple_of(2) && aligned_w > width && aligned_w - width < 16 {
            (aligned_w - width) / 2
        } else {
            0
        };
    let crop_bottom = if height > 0
        && height.is_multiple_of(2)
        && aligned_h > height
        && aligned_h - height < 16
    {
        (aligned_h - height) / 2
    } else {
        0
    };
    let display_w = aligned_w - crop_right * 2;
    let display_h = aligned_h - crop_bottom * 2;

    // 1. SPS (NAL unit type 7: 0x67, Constrained Baseline profile_idc=66, level_idc=31 or 42)
    let level_idc: u32 = if mb_w * mb_h > 3600 { 42 } else { 31 };
    let mut sps_bp = BitPacker::with_capacity(32);
    sps_bp.write_bits(0x67, 8);
    sps_bp.write_bits(66, 8); // Baseline
    sps_bp.write_bits(0xC0, 8); // Constrained Baseline
    sps_bp.write_bits(level_idc, 8);
    sps_bp.write_ue(0); // seq_parameter_set_id = 0
    sps_bp.write_ue(0); // log2_max_frame_num_minus4 = 0 (4-bit frame_num)
    sps_bp.write_ue(2); // pic_order_cnt_type = 2
    sps_bp.write_ue(1); // max_num_ref_frames = 1
    sps_bp.write_bit(0); // gaps_in_frame_num_value_allowed_flag = 0
    sps_bp.write_ue(mb_w - 1);
    sps_bp.write_ue(mb_h - 1);
    sps_bp.write_bit(1); // frame_mbs_only_flag = 1
    sps_bp.write_bit(1); // direct_8x8_inference_flag = 1
    if crop_right > 0 || crop_bottom > 0 {
        sps_bp.write_bit(1); // frame_cropping_flag = 1
        sps_bp.write_ue(0); // frame_crop_left_offset = 0
        sps_bp.write_ue(crop_right); // frame_crop_right_offset
        sps_bp.write_ue(0); // frame_crop_top_offset = 0
        sps_bp.write_ue(crop_bottom); // frame_crop_bottom_offset
    } else {
        sps_bp.write_bit(0); // frame_cropping_flag = 0
    }
    sps_bp.write_bit(0); // vui_parameters_present_flag = 0
    sps_bp.rbsp_trailing_bits();
    let sps = rbsp_add_emulation_prevention(&sps_bp.buf);

    // 2. PPS (NAL unit type 8: 0x68, CAVLC)
    let mut pps_bp = BitPacker::with_capacity(16);
    pps_bp.write_bits(0x68, 8);
    pps_bp.write_ue(0); // pic_parameter_set_id = 0
    pps_bp.write_ue(0); // seq_parameter_set_id = 0
    pps_bp.write_bit(0); // entropy_coding_mode_flag = 0 (CAVLC)
    pps_bp.write_bit(0); // bottom_field_pic_order_in_frame_present_flag = 0
    pps_bp.write_ue(0); // num_slice_groups_minus1 = 0
    pps_bp.write_ue(0); // num_ref_idx_l0_default_active_minus1 = 0
    pps_bp.write_ue(0); // num_ref_idx_l1_default_active_minus1 = 0
    pps_bp.write_bit(0); // weighted_pred_flag = 0
    pps_bp.write_bits(0, 2); // weighted_bipred_idc = 0
    pps_bp.write_se(0); // pic_init_qp_minus26 = 0
    pps_bp.write_se(0); // pic_init_qs_minus26 = 0
    pps_bp.write_se(0); // chroma_qp_index_offset = 0
    pps_bp.write_bit(1); // deblocking_filter_control_present_flag = 1
    pps_bp.write_bit(0); // constrained_intra_pred_flag = 0
    pps_bp.write_bit(0); // redundant_pic_cnt_present_flag = 0
    pps_bp.rbsp_trailing_bits();
    let pps = rbsp_add_emulation_prevention(&pps_bp.buf);

    // 3. IDR Slice (NAL unit type 5: 0x65)
    let total_mbs = (mb_w * mb_h) as usize;
    let est_cap = match style {
        SyntheticPatternStyle::AnimatedColorBarsIPcm => 64 + total_mbs * 390,
        SyntheticPatternStyle::CompactGrayI16x16 => 64 + total_mbs * 2,
    };
    let mut idr_bp = BitPacker::with_capacity(est_cap);
    idr_bp.write_bits(0x65, 8);
    idr_bp.write_ue(0); // first_mb_in_slice = 0
    idr_bp.write_ue(7); // slice_type = 7 (all I-slices)
    idr_bp.write_ue(0); // pic_parameter_set_id = 0
    idr_bp.write_bits(frame_idx & 0x0F, 4); // frame_num (4 bits)
    idr_bp.write_ue(frame_idx & 0x0F); // idr_pic_id
    idr_bp.write_bit(0); // no_output_of_prior_pics_flag = 0
    idr_bp.write_bit(0); // long_term_reference_flag = 0
    idr_bp.write_se(0); // slice_qp_delta = 0
    idr_bp.write_ue(1); // disable_deblocking_filter_idc = 1

    match style {
        SyntheticPatternStyle::CompactGrayI16x16 => {
            for _ in 0..total_mbs {
                idr_bp.write_ue(3); // I_16x16_2_0_0 (DC, CBPChroma=0, CBPLuma=0)
                idr_bp.write_ue(0); // intra_chroma_pred_mode = 0 (DC)
                idr_bp.write_se(0); // mb_qp_delta = 0
                idr_bp.write_bit(1); // Intra16x16DCLevel coeff_token (TotalCoeffs=0)
            }
        }
        SyntheticPatternStyle::AnimatedColorBarsIPcm => {
            // Classic 7-bar SMPTE BT.601 YUV 4:2:0 palette:
            // White, Yellow, Cyan, Green, Magenta, Red, Blue
            const BARS: [(u8, u8, u8); 7] = [
                (235, 128, 128), // White
                (210, 16, 146),  // Yellow
                (170, 166, 16),  // Cyan
                (145, 54, 34),   // Green
                (106, 202, 222), // Magenta
                (81, 90, 240),   // Red
                (41, 240, 110),  // Blue
            ];
            let sweep_col = frame_idx % mb_w;
            let bar_band_rows = (mb_h * 3) / 4;

            for mb_y in 0..mb_h {
                for mb_x in 0..mb_w {
                    let (y, cb, cr) = if mb_y < bar_band_rows {
                        let bar_idx = ((mb_x * 7) / mb_w).min(6) as usize;
                        BARS[bar_idx]
                    } else if mb_x == sweep_col {
                        // Moving bright cyan ThrowBeam sweep indicator in the bottom band
                        (235, 190, 64)
                    } else {
                        // Dark navy ThrowBeam footer gradient
                        let luma = 24u8.saturating_add(((mb_x * 32) / mb_w) as u8);
                        (luma, 164, 112)
                    };

                    idr_bp.write_ue(25); // mb_type = 25 (I_PCM)
                    idr_bp.byte_align_zero();
                    idr_bp.write_aligned_bytes(&[y; 256]);
                    idr_bp.write_aligned_bytes(&[cb; 64]);
                    idr_bp.write_aligned_bytes(&[cr; 64]);
                }
            }
        }
    }

    idr_bp.rbsp_trailing_bits();
    let idr_nalu = rbsp_add_emulation_prevention(&idr_bp.buf);

    SyntheticH264Frame {
        sps,
        pps,
        idr_nalu,
        width: display_w,
        height: display_h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_split_annex_b_nalus(data: &[u8]) -> Vec<&[u8]> {
        let mut positions: Vec<(usize, usize)> = Vec::new();
        let mut i = 0usize;
        while i + 2 < data.len() {
            if data[i] == 0 && data[i + 1] == 0 {
                if data[i + 2] == 1 {
                    positions.push((i, 3));
                    i += 3;
                    continue;
                } else if i + 3 < data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                    positions.push((i, 4));
                    i += 4;
                    continue;
                }
            }
            i += 1;
        }

        let mut nalus = Vec::with_capacity(positions.len());
        for idx in 0..positions.len() {
            let start = positions[idx].0 + positions[idx].1;
            let end = if idx + 1 < positions.len() {
                positions[idx + 1].0
            } else {
                data.len()
            };
            let mut slice = &data[start..end];
            while slice.last() == Some(&0) {
                slice = &slice[..slice.len() - 1];
            }
            if !slice.is_empty() {
                nalus.push(slice);
            }
        }
        nalus
    }

    #[test]
    fn test_swar_split_annex_b_matches_reference_across_tricky_patterns() {
        let edge_cases: &[&[u8]] = &[
            &[],
            &[0, 0],
            &[0, 0, 1],
            &[0, 0, 0, 1],
            // Mycroft borrow-propagation pattern (0x01 followed by zeros must NOT false-match)
            &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x65, 1, 0, 0, 0, 0],
            &[
                0, 0, 0, 0, 1, 0x67, 0, 0, 1, 0x68, 0, 0, 0, 0, 0, 1, 0x65, 0,
            ],
            &[0, 0, 1, 0, 0, 1, 0x41, 0, 0, 0, 1, 0x65],
        ];
        for &pat in edge_cases {
            for pad in 0..16 {
                let mut shifted = vec![0xFFu8; pad];
                shifted.extend_from_slice(pat);
                assert_eq!(
                    split_annex_b_nalus(&shifted),
                    reference_split_annex_b_nalus(&shifted),
                    "mismatch for pad={pad} pat={pat:?}"
                );
            }
        }

        // Deterministic PRNG stress over dense {0x00, 0x01, 0x02, 0x65} alphabet
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let alphabet = [0x00u8, 0x00, 0x00, 0x01, 0x01, 0x02, 0x65, 0xFF];
        for len in 0..256usize {
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                buf.push(alphabet[((state >> 60) as usize) & 7]);
            }
            assert_eq!(
                split_annex_b_nalus(&buf),
                reference_split_annex_b_nalus(&buf),
                "mismatch for len={len}"
            );
        }
    }

    #[test]
    fn test_burst_enqueued_video_frames_preserve_capture_pts_cadence() {
        use crate::airplay2::ptp::ptp_nanoseconds_from_compact;
        use crate::sans_io::DeterministicRng;
        use std::collections::BTreeMap;

        let clock = Arc::new(TimingClock::new(0x1122_3344_5566_7788, 0));
        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            "50000".to_string(),
        );
        assert!(clock.anchor_from_headers_at(&hdrs, 100_000_000));

        let mut machine = VideoChannelMachine::new(
            Arc::clone(&clock),
            vec![0x42u8; 32],
            Some(MirrorCipherMode::Unencrypted),
            1920,
            1080,
        );
        machine.begin_attempt(7100, 999).expect("begin_attempt");
        let _ = machine.poll_output();
        let mut rng = DeterministicRng::new(7);
        machine
            .handle_input(
                120_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: Some([127, 0, 0, 1]),
                },
                &mut rng,
            )
            .expect("tcp connected");

        // Advance wall-clock `last_video_compact` ahead of the captured video batch via a Heartbeat at t = 260 ms
        let burst_now_ns: TimestampNs = 260_000_000;
        machine
            .send_heartbeat(burst_now_ns)
            .expect("send heartbeat");
        if let Some(ProtocolOutput::SendTcp { bytes, .. }) = machine.poll_output() {
            let hb_hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE]).expect("hb");
            assert_eq!(hb_hdr.payload_type, PAYLOAD_TYPE_HEARTBEAT);
            assert_eq!(hb_hdr.network_time >> 63, 0);
        }

        // Enqueue 4 back-to-back 60 fps frames captured at 200.00, 216.67, 233.33, 250.00 ms
        // all in a single burst at `now_ns = 260 ms`: `network_time` MUST reflect capture `pts_ns`!
        let synth =
            build_synthetic_h264_test_frame(320, 192, 0, SyntheticPatternStyle::CompactGrayI16x16);
        let idr_au = synth.avcc_idr_au();
        let avcc_rec = synth.avcc_record();
        let capture_pts = [200_000_000u64, 216_666_667, 233_333_333, 250_000_000];
        // Pair `CodecData` with the first IDR's capture `pts_ns` (`200 ms`, 60 ms behind wall-clock
        // `last_video_compact` at `260 ms`): `CodecData` and its paired IDR must carry the EXACT
        // identical `network_time`!
        machine
            .send_codec_data_for_pts(burst_now_ns, capture_pts[0], &avcc_rec)
            .expect("send codec data at first IDR pts");
        for (idx, &pts_ns) in capture_pts.iter().enumerate() {
            machine
                .handle_input(
                    burst_now_ns + (idx as u64) * 1_000, // 1 us apart at TCP enqueue time!
                    ProtocolInput::EnqueueVideoFrame {
                        payload: &idr_au,
                        is_keyframe: idx == 0,
                        pts_ns,
                        width: 320,
                        height: 192,
                    },
                    &mut rng,
                )
                .expect("enqueue burst video frame");
        }

        let mut codec_data_ntp = None;
        let mut first_idr_ntp = None;
        let mut wire_times_ns = Vec::new();
        while let Some(out) = machine.poll_output() {
            if let ProtocolOutput::SendTcp {
                channel: ChannelId::VideoTcp,
                bytes,
            } = out
            {
                let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE])
                    .expect("unpack video hdr");
                assert_eq!(hdr.network_time >> 63, 0);
                if hdr.payload_type == PAYLOAD_TYPE_CODEC_DATA {
                    codec_data_ntp = Some(hdr.network_time);
                } else if hdr.payload_type == PAYLOAD_TYPE_VIDEO {
                    if first_idr_ntp.is_none() {
                        first_idr_ntp = Some(hdr.network_time);
                    }
                    wire_times_ns.push(ptp_nanoseconds_from_compact(hdr.network_time));
                }
            }
        }
        assert_eq!(
            codec_data_ntp.expect("codec data ntp"),
            first_idr_ntp.expect("first idr ntp"),
            "CodecData and its paired IDR must carry the exact identical network_time"
        );
        assert_eq!(wire_times_ns.len(), 4);
        for pair in wire_times_ns.windows(2) {
            let delta_ns = pair[1].saturating_sub(pair[0]);
            assert!(
                (16_666_000..=16_668_000).contains(&delta_ns),
                "expected ~16.67 ms spacing between burst-drained video frames, got {delta_ns} ns ({wire_times_ns:?})"
            );
        }
    }

    #[test]
    fn test_video_channel_machine_unanchored_to_anchored_transition_never_clamps_at_1900_epoch() {
        use crate::airplay2::ptp::{ptp_nanoseconds_from_compact, SENDER_BOOT_OFFSET_SECS};
        use std::collections::BTreeMap;

        struct ZeroRng;
        impl RngSource for ZeroRng {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), CoreError> {
                dest.fill(0);
                Ok(())
            }
        }

        // Start with an unanchored `TimingClock` (e.g. PTP session whose handshake omitted
        // `X-Apple-RequestReceivedTimestamp`).
        let clock = Arc::new(TimingClock::new(0, 0));
        let mut machine = VideoChannelMachine::new(
            Arc::clone(&clock),
            vec![0x77; 32],
            Some(MirrorCipherMode::HapDataStreamChaCha),
            320,
            192,
        );
        machine.begin_attempt(50015, 0x9988).expect("begin");
        let _ = machine.poll_output();
        let mut rng = ZeroRng;
        machine
            .handle_input(
                100_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: Some([127, 0, 0, 1]),
                },
                &mut rng,
            )
            .expect("tcp connected");
        machine
            .handle_timeout(250_000_000, &mut rng)
            .expect("probe ready");
        while machine.poll_output().is_some() {}

        let synth =
            build_synthetic_h264_test_frame(320, 192, 0, SyntheticPatternStyle::CompactGrayI16x16);
        let idr_au = synth.avcc_idr_au();
        let avcc_rec = synth.avcc_record();

        // Send CodecData + IDR #1 while unanchored -> `network_time` uses boot-relative offset
        // (`SENDER_BOOT_OFFSET_SECS = 1_000 s`, `bit 63 == 0`), NEVER 1900-epoch!
        machine
            .send_codec_data_for_pts(300_000_000, 300_000_000, &avcc_rec)
            .expect("unanchored codec data");
        machine
            .handle_input(
                300_000_000,
                ProtocolInput::EnqueueVideoFrame {
                    payload: &idr_au,
                    is_keyframe: true,
                    pts_ns: 300_000_000,
                    width: 320,
                    height: 192,
                },
                &mut rng,
            )
            .expect("unanchored IDR");
        let mut unanchored_codec_ntp = 0u64;
        let mut unanchored_ntp = 0u64;
        while let Some(out) = machine.poll_output() {
            if let ProtocolOutput::SendTcp { bytes, .. } = out {
                let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE]).expect("hdr");
                assert_eq!(hdr.network_time >> 63, 0);
                if hdr.payload_type == PAYLOAD_TYPE_CODEC_DATA {
                    unanchored_codec_ntp = hdr.network_time;
                } else if hdr.payload_type == PAYLOAD_TYPE_VIDEO {
                    unanchored_ntp = hdr.network_time;
                }
            }
        }
        assert_eq!(unanchored_ntp >> 32, SENDER_BOOT_OFFSET_SECS);
        assert_eq!(unanchored_codec_ntp, unanchored_ntp);

        // Now an in-session `OPTIONS *` probe anchors `TimingClock` to freshly rebooted receiver
        // uptime `50.000 s` (`< SENDER_BOOT_OFFSET_SECS`!) to verify domain transition resets
        // `last_video_ntp` cleanly without clamping at `1,000 s`!
        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "x-apple-requestreceivedtimestamp".to_string(),
            "50000".to_string(),
        );
        hdrs.insert("x-apple-processingtime".to_string(), "1".to_string());
        assert!(clock.observe_rtsp_headers_at(&hdrs, Some(3_198_000_000), 3_200_000_000));
        assert!(clock.is_anchored());

        for idx in 0..3u64 {
            let pts_ns = 3_200_000_000 + idx * 16_666_667;
            machine
                .handle_input(
                    pts_ns + 500_000,
                    ProtocolInput::EnqueueVideoFrame {
                        payload: &idr_au,
                        is_keyframe: true,
                        pts_ns,
                        width: 320,
                        height: 192,
                    },
                    &mut rng,
                )
                .expect("anchored video frame");
        }
        let mut anchored_secs = Vec::new();
        let mut anchored_ns = Vec::new();
        while let Some(out) = machine.poll_output() {
            if let ProtocolOutput::SendTcp { bytes, .. } = out {
                let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE]).expect("hdr");
                assert_eq!(hdr.network_time >> 63, 0);
                if hdr.payload_type == PAYLOAD_TYPE_VIDEO {
                    anchored_secs.push(hdr.network_time >> 32);
                    anchored_ns.push(ptp_nanoseconds_from_compact(hdr.network_time));
                }
            }
        }
        assert_eq!(anchored_secs, vec![50, 50, 50]);
        for pair in anchored_ns.windows(2) {
            let delta = pair[1].saturating_sub(pair[0]);
            assert!(
                (16_666_000..=16_668_000).contains(&delta),
                "anchored video frame spacing clamped or corrupted: {delta} ns ({anchored_ns:?})"
            );
        }
    }

    #[test]
    fn test_video_network_time_boot_domain_and_exact_codec_data_idr_pairing_all_paths() {
        use crate::airplay2::ptp::{NTP_EPOCH_OFFSET_SECS, SENDER_BOOT_OFFSET_SECS};
        use crate::sans_io::DeterministicRng;
        use std::net::TcpListener;
        use std::thread;

        let clock = Arc::new(TimingClock::new(0xABCD_1234, 0));
        clock.set_sender_master(true);
        assert_eq!(clock.timeline_id(), 0);

        // 1. Cipher probe pair (`preferred_cipher = None` -> `TcpConnected(VideoTcp)`)
        let mut machine =
            VideoChannelMachine::new(Arc::clone(&clock), vec![0x55u8; 32], None, 320, 192);
        machine.begin_attempt(50015, 0x1122).expect("begin");
        let _ = machine.poll_output();
        let mut rng = DeterministicRng::new(0x110);
        let probe_now_ns: TimestampNs = 1_250_000_000;
        machine
            .handle_input(
                probe_now_ns,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: Some([127, 0, 0, 1]),
                },
                &mut rng,
            )
            .expect("tcp connected");

        let mut probe_pkts = Vec::new();
        while let Some(out) = machine.poll_output() {
            if let ProtocolOutput::SendTcp { bytes, .. } = out {
                probe_pkts.push(bytes);
            }
        }
        assert_eq!(probe_pkts.len(), 2, "expected probe CodecData + probe IDR");
        let probe_codec_hdr =
            ApScreenProtocolHeader::unpack(&probe_pkts[0][..VIDEO_HEADER_SIZE]).expect("codec hdr");
        let probe_idr_hdr =
            ApScreenProtocolHeader::unpack(&probe_pkts[1][..VIDEO_HEADER_SIZE]).expect("idr hdr");
        assert_eq!(probe_codec_hdr.payload_type, PAYLOAD_TYPE_CODEC_DATA);
        assert_eq!(probe_idr_hdr.payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(probe_idr_hdr.frame_flags, FRAME_FLAG_IDR);
        assert_eq!(probe_codec_hdr.network_time >> 63, 0);
        assert_eq!(probe_idr_hdr.network_time >> 63, 0);
        assert_eq!(probe_idr_hdr.timeline_id, 0);
        assert_eq!(
            probe_codec_hdr.network_time, probe_idr_hdr.network_time,
            "cipher probe CodecData and IDR must share identical network_time"
        );
        assert_eq!(
            probe_idr_hdr.network_time >> 32,
            SENDER_BOOT_OFFSET_SECS + 1
        );
        let d4_at_probe = clock.ntp_compact_for_pts(probe_now_ns);
        assert_eq!(
            (d4_at_probe >> 32) - (probe_idr_hdr.network_time >> 32),
            NTP_EPOCH_OFFSET_SECS
        );

        machine
            .handle_timeout(probe_now_ns + VIDEO_CIPHER_PROBE_TIMEOUT_NS, &mut rng)
            .expect("probe ready");
        assert!(machine.is_ready());

        // 2. Out-of-window `pts_ns` (`pts_ns = 0`, stale `pts_ns < now - 500 ms`, future `pts_ns > now + 50 ms`)
        let synth =
            build_synthetic_h264_test_frame(320, 192, 1, SyntheticPatternStyle::CompactGrayI16x16);
        let avcc_rec = synth.avcc_record();
        let idr_au = synth.avcc_idr_au();

        for (step, (now_ns, out_pts)) in [
            (0u64, (2_000_000_000u64, 0u64)),
            (1u64, (3_000_000_000u64, 1_000_000_000u64)), // 2.0 s behind (> 500 ms)
            (2u64, (4_000_000_000u64, 4_200_000_000u64)), // 200 ms ahead (> 50 ms)
        ] {
            machine
                .send_codec_data_for_pts(now_ns, out_pts, &avcc_rec)
                .expect("codec out-of-window");
            machine
                .handle_input(
                    now_ns + step * 1_000, // even if wall-clock advances slightly before EnqueueVideoFrame
                    ProtocolInput::EnqueueVideoFrame {
                        payload: &idr_au,
                        is_keyframe: true,
                        pts_ns: out_pts,
                        width: 320,
                        height: 192,
                    },
                    &mut rng,
                )
                .expect("idr out-of-window");
            let Some(ProtocolOutput::SendTcp { bytes: c_bytes, .. }) = machine.poll_output() else {
                panic!("expected CodecData");
            };
            let Some(ProtocolOutput::SendTcp { bytes: v_bytes, .. }) = machine.poll_output() else {
                panic!("expected IDR");
            };
            let c_hdr = ApScreenProtocolHeader::unpack(&c_bytes[..VIDEO_HEADER_SIZE]).expect("c");
            let v_hdr = ApScreenProtocolHeader::unpack(&v_bytes[..VIDEO_HEADER_SIZE]).expect("v");
            assert_eq!(c_hdr.network_time >> 63, 0);
            assert_eq!(v_hdr.network_time >> 63, 0);
            assert_eq!(v_hdr.timeline_id, 0);
            assert_eq!(
                c_hdr.network_time, v_hdr.network_time,
                "out-of-window CodecData + IDR pair {step} must carry identical network_time"
            );
            assert_eq!(
                v_hdr.network_time >> 32,
                SENDER_BOOT_OFFSET_SECS + (now_ns / 1_000_000_000)
            );
        }

        // 3. Annex-B keyframe (`00 00 00 01 SPS || 00 00 00 01 PPS || 00 00 00 01 IDR`) + Heartbeat
        let synth_hd =
            build_synthetic_h264_test_frame(640, 368, 2, SyntheticPatternStyle::CompactGrayI16x16);
        let mut annex_b = Vec::new();
        for nalu in [&synth_hd.sps, &synth_hd.pps, &synth_hd.idr_nalu] {
            annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            annex_b.extend_from_slice(nalu);
        }
        let ab_now_ns = 5_500_000_000u64;
        let ab_pts_ns = 5_480_000_000u64; // in-window (-20 ms)
        machine
            .send_video_payload(ab_now_ns, &annex_b, true, ab_pts_ns, 640, 368)
            .expect("annex-b video payload");
        machine
            .send_heartbeat(ab_now_ns + 10_000_000)
            .expect("heartbeat");

        let Some(ProtocolOutput::SendTcp {
            bytes: ab_c_bytes, ..
        }) = machine.poll_output()
        else {
            panic!("expected Annex-B CodecData");
        };
        let Some(ProtocolOutput::SendTcp {
            bytes: ab_v_bytes, ..
        }) = machine.poll_output()
        else {
            panic!("expected Annex-B IDR");
        };
        let Some(ProtocolOutput::SendTcp {
            bytes: hb_bytes, ..
        }) = machine.poll_output()
        else {
            panic!("expected Heartbeat");
        };
        let ab_c_hdr =
            ApScreenProtocolHeader::unpack(&ab_c_bytes[..VIDEO_HEADER_SIZE]).expect("ab c");
        let ab_v_hdr =
            ApScreenProtocolHeader::unpack(&ab_v_bytes[..VIDEO_HEADER_SIZE]).expect("ab v");
        let hb_hdr = ApScreenProtocolHeader::unpack(&hb_bytes[..VIDEO_HEADER_SIZE]).expect("hb");
        assert_eq!(ab_c_hdr.payload_type, PAYLOAD_TYPE_CODEC_DATA);
        assert_eq!(ab_v_hdr.payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(hb_hdr.payload_type, PAYLOAD_TYPE_HEARTBEAT);
        assert_eq!(ab_c_hdr.network_time >> 63, 0);
        assert_eq!(ab_v_hdr.network_time >> 63, 0);
        assert_eq!(hb_hdr.network_time >> 63, 0);
        assert_eq!(ab_v_hdr.timeline_id, 0);
        assert_eq!(hb_hdr.timeline_id, 0);
        assert_eq!(ab_c_hdr.network_time, ab_v_hdr.network_time);

        // 4. Synchronous `VideoSender` over localhost TCP
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind video listener");
        let addr = listener.local_addr().expect("local addr");
        let reader = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut hdrs = Vec::new();
            let mut hbuf = [0u8; VIDEO_HEADER_SIZE];
            while sock.read_exact(&mut hbuf).is_ok() {
                let hdr = ApScreenProtocolHeader::unpack(&hbuf).expect("unpack");
                let mut body = vec![0u8; hdr.payload_size as usize];
                if !body.is_empty() {
                    sock.read_exact(&mut body).expect("read body");
                }
                hdrs.push(hdr);
            }
            hdrs
        });

        {
            let mut sender = VideoSender::connect(
                addr,
                MirrorCipherMode::HapDataStreamChaCha,
                &[0x66u8; 32],
                0x3344,
                Arc::clone(&clock),
                320.0,
                192.0,
            )
            .expect("connect VideoSender");
            sender.send_codec_data(&avcc_rec).expect("sync codec data");
            sender
                .send_frame(&idr_au, true, None)
                .expect("sync paired idr");
            sender.send_heartbeat().expect("sync heartbeat");
        }

        let sync_hdrs = reader.join().expect("join reader");
        assert_eq!(sync_hdrs.len(), 3);
        assert_eq!(sync_hdrs[0].payload_type, PAYLOAD_TYPE_CODEC_DATA);
        assert_eq!(sync_hdrs[1].payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(sync_hdrs[2].payload_type, PAYLOAD_TYPE_HEARTBEAT);
        for h in &sync_hdrs {
            assert_eq!(h.network_time >> 63, 0);
        }
        assert_eq!(sync_hdrs[0].network_time, sync_hdrs[1].network_time);
        assert_eq!(sync_hdrs[1].timeline_id, 0);
        assert_eq!(sync_hdrs[2].timeline_id, 0);
    }

    #[test]
    fn test_window_straddle_orphaned_codec_expiry_reprobe_and_annex_b_non_idr_guard() {
        use crate::airplay2::ptp::SENDER_BOOT_OFFSET_SECS;
        use crate::sans_io::DeterministicRng;

        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut rng = DeterministicRng::new(0xC0DE_DA7A);

        // 1. Rapid cipher-reprobe (`TcpClosed` during probing -> `begin_attempt` #2 -> Annex-B IDR
        //    must still emit live `0x01` CodecData even if `last_avcc` was populated on attempt #1).
        let mut machine =
            VideoChannelMachine::new(Arc::clone(&clock), vec![0x33u8; 32], None, 1920, 1080);
        machine.begin_attempt(50015, 0x1001).expect("attempt 1");
        let _ = machine.poll_output();
        machine
            .handle_input(
                1_000_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: Some([127, 0, 0, 1]),
                },
                &mut rng,
            )
            .expect("tcp connected 1");
        while machine.poll_output().is_some() {}

        // Simulate `send_codec_data` caching `last_avcc` & `pending_codec_ntp` right before `TcpClosed`
        let synth_1080 = build_synthetic_h264_test_frame(
            1920,
            1088,
            0,
            SyntheticPatternStyle::CompactGrayI16x16,
        );
        machine
            .send_codec_data_for_pts(1_050_000_000, 1_050_000_000, &synth_1080.avcc_record())
            .expect("pre-close codec data");
        while machine.poll_output().is_some() {}
        machine
            .handle_input(
                1_060_000_000,
                ProtocolInput::TcpClosed {
                    channel: ChannelId::VideoTcp,
                },
                &mut rng,
            )
            .expect("probe rejected -> NeedsRtspReprobe");
        assert!(machine.take_reprobe_requested());

        // Attempt #2 on rotated `stream_conn_id` (`Aes128CtrStreamKey16`)
        machine.begin_attempt(50016, 0x1002).expect("attempt 2");
        let _ = machine.poll_output();
        machine
            .handle_input(
                1_100_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: Some([127, 0, 0, 1]),
                },
                &mut rng,
            )
            .expect("tcp connected 2");
        while machine.poll_output().is_some() {}
        machine
            .handle_timeout(1_100_000_000 + VIDEO_CIPHER_PROBE_TIMEOUT_NS, &mut rng)
            .expect("attempt 2 ready");
        assert!(machine.is_ready());

        // Annex-B IDR with the same `synth_1080` SPS/PPS MUST re-emit `0x01` CodecData on connection #2
        // and pair its `network_time` at `1_300_000_000` (NOT stale `1_050_000_000` from attempt #1!).
        let mut annex_b_1080 = Vec::new();
        for nalu in [&synth_1080.sps, &synth_1080.pps, &synth_1080.idr_nalu] {
            annex_b_1080.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            annex_b_1080.extend_from_slice(nalu);
        }
        machine
            .send_video_payload(
                1_300_000_000,
                &annex_b_1080,
                true,
                1_300_000_000,
                1920,
                1080,
            )
            .expect("annex-b idr after reprobe");
        let Some(ProtocolOutput::SendTcp {
            bytes: rc_bytes, ..
        }) = machine.poll_output()
        else {
            panic!("expected CodecData on new connection after reprobe");
        };
        let Some(ProtocolOutput::SendTcp {
            bytes: rv_bytes, ..
        }) = machine.poll_output()
        else {
            panic!("expected IDR after reprobe");
        };
        let rc_hdr = ApScreenProtocolHeader::unpack(&rc_bytes[..VIDEO_HEADER_SIZE]).expect("rc");
        let rv_hdr = ApScreenProtocolHeader::unpack(&rv_bytes[..VIDEO_HEADER_SIZE]).expect("rv");
        assert_eq!(rc_hdr.payload_type, PAYLOAD_TYPE_CODEC_DATA);
        assert_eq!(rv_hdr.payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(rc_hdr.network_time, rv_hdr.network_time);
        assert_eq!(rc_hdr.source_width, 1920.0);
        assert_eq!(rc_hdr.source_height, 1080.0);
        assert_eq!(
            rv_hdr.network_time,
            clock.video_ntp_compact_for_pts(1_300_000_000)
        );

        // 2. Window-boundary straddling: `pts_ns` is in-window (`now1 - 499.5 ms`) when
        //    `send_codec_data_for_pts` runs at `now1`, then crosses `-500 ms` (`now2 - 500.5 ms`)
        //    when `EnqueueVideoFrame` runs `1 ms` later at `now2` -> MUST still pair identically!
        let synth_720 =
            build_synthetic_h264_test_frame(1280, 720, 1, SyntheticPatternStyle::CompactGrayI16x16);
        let now1 = 3_000_000_000u64;
        let straddle_pts = now1 - 499_500_000; // 2_500_500_000 (-499.5 ms at now1, -500.5 ms at now2)
        let now2 = now1 + 1_000_000; // +1 ms later
        machine.set_source_dimensions(1280, 720);
        machine
            .send_codec_data_for_pts(now1, straddle_pts, &synth_720.avcc_record())
            .expect("straddle codec data");
        machine
            .handle_input(
                now2,
                ProtocolInput::EnqueueVideoFrame {
                    payload: &synth_720.avcc_idr_au(),
                    is_keyframe: true,
                    pts_ns: straddle_pts,
                    width: 1280,
                    height: 720,
                },
                &mut rng,
            )
            .expect("straddle idr");
        let Some(ProtocolOutput::SendTcp {
            bytes: sc_bytes, ..
        }) = machine.poll_output()
        else {
            panic!("expected straddle CodecData");
        };
        let Some(ProtocolOutput::SendTcp {
            bytes: sv_bytes, ..
        }) = machine.poll_output()
        else {
            panic!("expected straddle IDR");
        };
        let sc_hdr = ApScreenProtocolHeader::unpack(&sc_bytes[..VIDEO_HEADER_SIZE]).expect("sc");
        let sv_hdr = ApScreenProtocolHeader::unpack(&sv_bytes[..VIDEO_HEADER_SIZE]).expect("sv");
        assert_eq!(sc_hdr.source_width, 1280.0);
        assert_eq!(sc_hdr.source_height, 720.0);
        assert_eq!(
            sc_hdr.network_time, sv_hdr.network_time,
            "CodecData + IDR straddling the -500 ms window boundary must still share identical network_time"
        );

        // 3. Orphaned `send_codec_data` (`> 500 ms` before next IDR) expires cleanly so the late IDR
        //    receives a fresh live timestamp instead of being stamped seconds in the past!
        machine
            .send_codec_data(4_000_000_000, &synth_1080.avcc_record())
            .expect("orphaned codec data at 4.0s");
        let _ = machine.poll_output();
        machine
            .handle_input(
                8_000_000_000, // 4.0 seconds later (> 500 ms pairing window)
                ProtocolInput::EnqueueVideoFrame {
                    payload: &synth_1080.avcc_idr_au(),
                    is_keyframe: true,
                    pts_ns: 8_000_000_000,
                    width: 1920,
                    height: 1080,
                },
                &mut rng,
            )
            .expect("late idr at 8.0s");
        let Some(ProtocolOutput::SendTcp {
            bytes: late_bytes, ..
        }) = machine.poll_output()
        else {
            panic!("expected late IDR");
        };
        let late_hdr =
            ApScreenProtocolHeader::unpack(&late_bytes[..VIDEO_HEADER_SIZE]).expect("late hdr");
        assert_eq!(late_hdr.network_time >> 32, SENDER_BOOT_OFFSET_SECS + 8);

        // 4. Non-IDR Annex-B slice carrying SPS+PPS before first IDR is rejected WITHOUT emitting
        //    an orphaned `0x01` CodecData packet or poisoning `last_avcc`!
        let mut fresh = VideoChannelMachine::new(
            Arc::clone(&clock),
            vec![0x44u8; 32],
            Some(MirrorCipherMode::HapDataStreamChaCha),
            640,
            368,
        );
        fresh.begin_attempt(50017, 0x2001).expect("fresh begin");
        let _ = fresh.poll_output();
        fresh
            .handle_input(
                9_000_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: Some([127, 0, 0, 1]),
                },
                &mut rng,
            )
            .expect("fresh connected");
        let synth_640 =
            build_synthetic_h264_test_frame(640, 368, 0, SyntheticPatternStyle::CompactGrayI16x16);
        let mut non_idr_annex_b = Vec::new();
        for nalu in [
            synth_640.sps.as_slice(),
            synth_640.pps.as_slice(),
            &[0x41, 0x9A, 0x24],
        ] {
            non_idr_annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            non_idr_annex_b.extend_from_slice(nalu);
        }
        assert!(fresh
            .send_video_payload(
                9_100_000_000,
                &non_idr_annex_b,
                false,
                9_100_000_000,
                640,
                368
            )
            .is_err());
        assert!(
            fresh.poll_output().is_none(),
            "rejected non-IDR Annex-B frame must not leak orphaned CodecData onto VideoTcp"
        );
        let mut idr_annex_b = Vec::new();
        for nalu in [&synth_640.sps, &synth_640.pps, &synth_640.idr_nalu] {
            idr_annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            idr_annex_b.extend_from_slice(nalu);
        }
        fresh
            .send_video_payload(9_200_000_000, &idr_annex_b, true, 9_200_000_000, 640, 368)
            .expect("valid Annex-B IDR");
        let Some(ProtocolOutput::SendTcp { bytes: fc, .. }) = fresh.poll_output() else {
            panic!("expected CodecData before valid Annex-B IDR");
        };
        let Some(ProtocolOutput::SendTcp { bytes: fv, .. }) = fresh.poll_output() else {
            panic!("expected valid Annex-B IDR");
        };
        let fc_hdr = ApScreenProtocolHeader::unpack(&fc[..VIDEO_HEADER_SIZE]).expect("fc");
        let fv_hdr = ApScreenProtocolHeader::unpack(&fv[..VIDEO_HEADER_SIZE]).expect("fv");
        assert_eq!(fc_hdr.payload_type, PAYLOAD_TYPE_CODEC_DATA);
        assert_eq!(fv_hdr.payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(fc_hdr.network_time, fv_hdr.network_time);

        // Sending a SECOND Annex-B IDR with the EXACT SAME SPS/PPS (`idr_annex_b`) MUST ALSO
        // emit a paired `0x01` CodecData packet (`config-interval=-1` parity)!
        fresh
            .send_video_payload(11_200_000_000, &idr_annex_b, true, 11_200_000_000, 640, 368)
            .expect("second Annex-B IDR with unchanged SPS/PPS");
        let Some(ProtocolOutput::SendTcp { bytes: fc2, .. }) = fresh.poll_output() else {
            panic!("expected CodecData before every Annex-B IDR even when SPS/PPS unchanged");
        };
        let Some(ProtocolOutput::SendTcp { bytes: fv2, .. }) = fresh.poll_output() else {
            panic!("expected second Annex-B IDR");
        };
        let fc2_hdr = ApScreenProtocolHeader::unpack(&fc2[..VIDEO_HEADER_SIZE]).expect("fc2");
        let fv2_hdr = ApScreenProtocolHeader::unpack(&fv2[..VIDEO_HEADER_SIZE]).expect("fv2");
        assert_eq!(fc2_hdr.payload_type, PAYLOAD_TYPE_CODEC_DATA);
        assert_eq!(fv2_hdr.payload_type, PAYLOAD_TYPE_VIDEO);
        assert_eq!(fc2_hdr.network_time, fv2_hdr.network_time);
    }

    #[test]
    fn test_avcc_high_profile_iso_14496_15_ext_1080p_crop_filler_strip_and_keepalive() {
        // 1. ISO/IEC 14496-15 §5.3.3.1.2:
        //    - Constrained Baseline (`profile_idc = 66`): NO 4-byte chroma extension
        let cb_sps = [0x67u8, 66, 0xE0, 42, 0xAC];
        let pps = [0x68u8, 0xCE, 0x3C, 0x80];
        let cb_no_trailer = build_avcc_record(&cb_sps, &pps, false);
        assert_eq!(
            cb_no_trailer.len(),
            6 + 2 + cb_sps.len() + 1 + 2 + pps.len()
        );
        assert!(cb_no_trailer.ends_with(&pps));
        let cb_with_trailer = build_avcc_record(&cb_sps, &pps, true);
        assert_eq!(cb_with_trailer.len(), cb_no_trailer.len() + 4);
        assert!(cb_with_trailer.ends_with(&[0x02, 0x00, 0x00, 0x00]));

        //    - High Profile (`profile_idc = 100`): MUST include `[0xFD, 0xF8, 0xF8, 0x00]`
        //      immediately before `APPLE_TV_AVCC_TRAILER` (`[0x02, 0x00, 0x00, 0x00]`)!
        let hi_sps = [0x67u8, 100, 0x00, 42, 0xAC];
        let hi_no_trailer = build_avcc_record(&hi_sps, &pps, false);
        assert_eq!(
            hi_no_trailer.len(),
            6 + 2 + hi_sps.len() + 1 + 2 + pps.len() + 4
        );
        assert!(hi_no_trailer.ends_with(&[0xFD, 0xF8, 0xF8, 0x00]));
        let hi_with_trailer = build_avcc_record(&hi_sps, &pps, true);
        assert_eq!(hi_with_trailer.len(), hi_no_trailer.len() + 4);
        assert!(hi_with_trailer.ends_with(&[0xFD, 0xF8, 0xF8, 0x00, 0x02, 0x00, 0x00, 0x00]));

        // 2. `build_synthetic_h264_test_frame(1920, 1080, ...)` sets `level_idc = 42` and
        //    `frame_cropping_flag = 1` (`crop_bottom = 4` -> exact `1920x1080` display dimensions!)
        let synth_1080 = build_synthetic_h264_test_frame(
            1920,
            1080,
            0,
            SyntheticPatternStyle::CompactGrayI16x16,
        );
        assert_eq!((synth_1080.width, synth_1080.height), (1920, 1080));
        assert_eq!(synth_1080.sps[1], 66);
        assert_eq!(synth_1080.sps[3], 42);
        let synth_1088 = build_synthetic_h264_test_frame(
            1920,
            1088,
            0,
            SyntheticPatternStyle::CompactGrayI16x16,
        );
        assert_eq!((synth_1088.width, synth_1088.height), (1920, 1088));
        assert!(
            synth_1080.sps.len() > synth_1088.sps.len(),
            "1920x1080 SPS must encode frame_cropping_flag=1 offsets vs uncropped 1920x1088"
        );

        // 3. `convert_annex_b_to_avcc` strips `0x09` AUD and `0x0C` Filler Data
        let mut padded_ab = Vec::new();
        padded_ab.extend_from_slice(&[0, 0, 0, 1, 0x09, 0x10]); // AUD
        padded_ab.extend_from_slice(&[0, 0, 0, 1, 0x41, 0x9A, 0x24]); // P-slice
        padded_ab.extend_from_slice(&[0, 0, 0, 1, 0x0C]); // Filler Data
        padded_ab.extend(std::iter::repeat_n(0xFFu8, 4096));
        padded_ab.push(0x80);
        let conv = convert_annex_b_to_avcc(&padded_ab).expect("convert with AUD + Filler");
        assert!(!conv.is_idr);
        assert_eq!(conv.avcc_payload, vec![0, 0, 0, 3, 0x41, 0x9A, 0x24]);

        // 4. `configure_video_qos_tcp` enables `SO_KEEPALIVE = 1`
        #[cfg(unix)]
        {
            use std::net::TcpListener;
            use std::os::unix::io::AsRawFd;
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let stream = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
            let (_srv, _) = listener.accept().expect("accept");
            configure_video_qos_tcp(&stream);
            let mut val: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `stream.as_raw_fd()` is a live open TCP socket, `&mut val` is a valid
            // writable `libc::c_int`, and `&mut len` is initialized to `size_of::<libc::c_int>()`.
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_KEEPALIVE,
                    (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            assert_ne!(val, 0, "SO_KEEPALIVE must be enabled on VideoTcp");
        }
    }

    #[test]
    fn test_avcc_256_to_511_byte_prefix_never_collides_with_annex_b_start_code() {
        use crate::sans_io::DeterministicRng;

        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut machine = VideoChannelMachine::new(
            Arc::clone(&clock),
            vec![0x55u8; 32],
            Some(MirrorCipherMode::Unencrypted),
            1920,
            1080,
        );
        machine.begin_attempt(7105, 0x7777).expect("begin_attempt");
        let _ = machine.poll_output();
        let mut rng = DeterministicRng::new(99);
        machine
            .handle_input(
                100_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: Some([127, 0, 0, 1]),
                },
                &mut rng,
            )
            .expect("tcp connected");

        // Sweep every AVCC NALU size 2..=520 bytes (including 256..=511 where BE length starts with
        // `[0x00, 0x00, 0x01, LL]`, critical LL & 0x1F == 9 | 12 | 5 sizes like 265, 268, 261,
        // `LL >= 0x80` sizes 384..=511, and trailing `0x00` RBSP bytes).
        for nalu_len in 2..=520usize {
            let mut nalu = vec![0x02u8; nalu_len];
            nalu[0] = if nalu_len == 2 { 0x65 } else { 0x41 };
            nalu[1] = 0x9A; // `first_mb_in_slice = 0` (`ue(0)` MSB = 1)
            if nalu_len >= 4 {
                // Legitimate trailing zero byte inside EBSP payload that must NOT be trimmed
                nalu[nalu_len - 1] = 0x00;
            }
            let avcc = pack_avcc_access_unit(&[&nalu]);
            assert!(
                is_valid_avcc_access_unit(&avcc),
                "AVCC NALU len={nalu_len} must validate as AVCC"
            );

            let t_ns = 200_000_000 + (nalu_len as u64) * 1_000_000;
            machine
                .send_video_payload(t_ns, &avcc, nalu_len == 2, t_ns, 1920, 1080)
                .unwrap_or_else(|e| panic!("AVCC NALU len={nalu_len} failed: {e}"));

            let Some(ProtocolOutput::SendTcp { bytes, .. }) = machine.poll_output() else {
                panic!("expected SendTcp for AVCC NALU len={nalu_len}");
            };
            let hdr = ApScreenProtocolHeader::unpack(&bytes[..VIDEO_HEADER_SIZE]).expect("hdr");
            assert_eq!(hdr.payload_type, PAYLOAD_TYPE_VIDEO);
            assert_eq!(
                hdr.frame_flags,
                if nalu_len == 2 {
                    FRAME_FLAG_IDR
                } else {
                    FRAME_FLAG_NON_IDR
                },
                "frame_flags corrupted at AVCC NALU len={nalu_len}"
            );
            assert_eq!(
                &bytes[VIDEO_HEADER_SIZE..],
                avcc.as_slice(),
                "wire AVCC payload corrupted at NALU len={nalu_len}"
            );
            assert!(
                machine.poll_output().is_none(),
                "unexpected spurious extra packet at AVCC NALU len={nalu_len}"
            );
        }

        // Also verify real 384x240 `CompactGrayI16x16` (~365B -> `00 00 01 xx` prefix) round-trips intact
        let synth_small =
            build_synthetic_h264_test_frame(384, 240, 0, SyntheticPatternStyle::CompactGrayI16x16);
        let small_idr_au = synth_small.avcc_idr_au();
        assert!((256..=511).contains(&(small_idr_au.len() - 4)));
        assert_eq!(&small_idr_au[..3], &[0x00, 0x00, 0x01]);
        assert!(is_valid_avcc_access_unit(&small_idr_au));

        // Conversely, both 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) Annex-B buffers must NOT
        // match `is_valid_avcc_access_unit` and must strip non-VCL (SPS/PPS/SEI/AUD/Filler) from AVCC.
        let mut ab_3byte = Vec::new();
        for nalu in [
            synth_small.sps.as_slice(),
            synth_small.pps.as_slice(),
            &[0x06, 0x05, 0x01, 0xAA, 0x80], // SEI
            &[0x09, 0x10],                   // AUD
            synth_small.idr_nalu.as_slice(),
            &[0x0C, 0xFF, 0xFF, 0x80], // Filler
        ] {
            ab_3byte.extend_from_slice(&[0x00, 0x00, 0x01]);
            ab_3byte.extend_from_slice(nalu);
        }
        assert!(!is_valid_avcc_access_unit(&ab_3byte));
        let conv3 = convert_annex_b_to_avcc(&ab_3byte).expect("3-byte Annex-B convert");
        assert!(conv3.is_idr);
        assert_eq!(conv3.sps.as_deref(), Some(synth_small.sps.as_slice()));
        assert_eq!(conv3.pps.as_deref(), Some(synth_small.pps.as_slice()));
        assert_eq!(conv3.avcc_payload, small_idr_au);

        // Single-slice 3-byte-start-code Annex-B buffer whose length collides with `4 + (0x100 | 0x41)` = 325B
        let mut single_ab_p = vec![0x00, 0x00, 0x01, 0x41, 0x9A];
        single_ab_p.resize(4 + 0x0141, 0x24);
        assert!(
            !is_valid_avcc_access_unit(&single_ab_p),
            "single-NALU 3-byte Annex-B P-slice of exact colliding length must be rejected by forbidden_zero_bit"
        );
    }

    #[test]
    fn test_video_cipher_probe_never_downgrades_to_plaintext_on_mitm_rsts() {
        use crate::sans_io::DeterministicRng;

        assert_eq!(CIPHER_PROBE_ORDER.len(), 4);
        assert!(
            !CIPHER_PROBE_ORDER.contains(&MirrorCipherMode::Unencrypted),
            "CIPHER_PROBE_ORDER must never contain MirrorCipherMode::Unencrypted"
        );

        let clock = Arc::new(TimingClock::new(0, 0));
        let mut rng = DeterministicRng::new(0x5EED_B10C);
        let mut machine = VideoChannelMachine::new(
            Arc::clone(&clock),
            vec![0xAB; 32],
            None, // Default auto-probe
            1280,
            720,
        );

        let mut attempted = Vec::new();
        for attempt_idx in 0..4usize {
            let now_ns = (attempt_idx as u64 + 1) * 1_000_000_000;
            machine
                .begin_attempt(7100 + attempt_idx as u16, 100 + attempt_idx as u64)
                .expect("begin encrypted probe attempt");
            let mode = machine.active_cipher().expect("active cipher");
            assert_ne!(
                mode,
                MirrorCipherMode::Unencrypted,
                "default video probe must never select Unencrypted"
            );
            attempted.push(mode);

            machine
                .handle_input(
                    now_ns,
                    ProtocolInput::TcpConnected {
                        channel: ChannelId::VideoTcp,
                        local_ip: None,
                    },
                    &mut rng,
                )
                .expect("connected");
            while machine.poll_output().is_some() {}

            let rst_res = machine.handle_input(
                now_ns + 5_000_000,
                ProtocolInput::TcpClosed {
                    channel: ChannelId::VideoTcp,
                },
                &mut rng,
            );
            if attempt_idx < 3 {
                rst_res.expect("probe advances to next encrypted cipher");
                assert!(machine.take_reprobe_requested());
                assert_ne!(machine.active_cipher(), Some(MirrorCipherMode::Unencrypted));
            } else {
                assert!(
                    matches!(rst_res, Err(CoreError::Network(_))),
                    "exhausting all 4 encrypted modes must fail instead of falling back to plaintext"
                );
                assert_eq!(machine.state(), VideoChannelState::Closed);
                assert!(!machine.take_reprobe_requested());
            }
        }
        assert_eq!(attempted.as_slice(), &CIPHER_PROBE_ORDER);

        // Explicit diagnostic opt-in (`Some(MirrorCipherMode::Unencrypted)`) still works.
        let mut explicit_plain = VideoChannelMachine::new(
            clock,
            vec![0xAB; 32],
            Some(MirrorCipherMode::Unencrypted),
            1280,
            720,
        );
        explicit_plain
            .begin_attempt(7200, 999)
            .expect("explicit unencrypted begin");
        explicit_plain
            .handle_input(
                10_000_000,
                ProtocolInput::TcpConnected {
                    channel: ChannelId::VideoTcp,
                    local_ip: None,
                },
                &mut rng,
            )
            .expect("explicit unencrypted ready");
        assert_eq!(
            explicit_plain.state(),
            VideoChannelState::Ready {
                mode: MirrorCipherMode::Unencrypted
            }
        );
    }
}
