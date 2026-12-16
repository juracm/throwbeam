// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! HomeKit Accessory Protocol (HAP) ChaCha20-Poly1305 framing and HKDF-SHA512 key derivation.

use std::fmt;
use std::io::{self, Read, Write};

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroize;

use crate::error::CoreError;

/// Maximum plaintext payload bytes per HomeKit HAP encrypted frame.
pub const MAX_HAP_FRAME_LEN: usize = 1024;
/// Poly1305 authentication tag size in bytes.
pub const HAP_TAG_LEN: usize = 16;
/// Maximum consecutive 0-byte authenticated HAP keepalive frames permitted before rejecting the
/// stream as a keepalive-spin DoS.
pub const MAX_CONSECUTIVE_HAP_KEEPALIVES: usize = 64;
/// Maximum unparsed inbound ciphertext bytes buffered in [`HapCodec`] (`8 MiB`).
pub const MAX_HAP_RX_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Derives a 32-byte key using RFC 5869 HKDF-SHA-512.
pub fn hkdf_sha512_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], CoreError> {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|e| CoreError::Crypto(format!("HKDF-SHA-512 expand failed: {e}")))?;
    Ok(okm)
}

/// Derives the directional HAP control channel keys (`Control-Salt`) from the session shared secret.
///
/// Returns `(write_key, read_key)`.
pub fn derive_hap_control_keys(shared_secret: &[u8]) -> Result<([u8; 32], [u8; 32]), CoreError> {
    let write_key = hkdf_sha512_32(
        shared_secret,
        b"Control-Salt",
        b"Control-Write-Encryption-Key",
    )?;
    let read_key = hkdf_sha512_32(
        shared_secret,
        b"Control-Salt",
        b"Control-Read-Encryption-Key",
    )?;
    Ok((write_key, read_key))
}

/// Derives the directional HAP event channel keys (`Events-Salt`) from the session shared secret.
///
/// Note Apple's event channel directionality:
/// - Receiver encrypts events using `"Events-Write-Encryption-Key"` (so sender's `read_key`)
/// - Sender encrypts event replies using `"Events-Read-Encryption-Key"` (so sender's `write_key`)
///
/// Returns `(write_key, read_key)`.
pub fn derive_hap_event_keys(shared_secret: &[u8]) -> Result<([u8; 32], [u8; 32]), CoreError> {
    let read_key = hkdf_sha512_32(
        shared_secret,
        b"Events-Salt",
        b"Events-Write-Encryption-Key",
    )?;
    let write_key = hkdf_sha512_32(shared_secret, b"Events-Salt", b"Events-Read-Encryption-Key")?;
    Ok((write_key, read_key))
}

/// Pure `sans-I/O` HomeKit Accessory Protocol (HAP) ChaCha20-Poly1305 AEAD state machine.
///
/// Frame wire format (max `1024` plaintext bytes per frame):
/// ```text
/// [2-byte LE plaintext length L] + [ChaCha20 ciphertext (L bytes)] + [16-byte Poly1305 tag]
/// ```
/// - **Nonce (12 bytes):** `0x00 0x00 0x00 0x00 || u64 LE frame counter (0, 1, 2, ...)`
/// - **AAD (2 bytes):** The 2-byte Little-Endian length header `[L_lo, L_hi]`.
pub struct HapCodec {
    write_cipher: ChaCha20Poly1305,
    read_cipher: ChaCha20Poly1305,
    write_seq: u64,
    read_seq: u64,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    consecutive_keepalives: usize,
    rx_overflowed: bool,
}

impl fmt::Debug for HapCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HapCodec")
            .field("write_cipher", &"[REDACTED]")
            .field("read_cipher", &"[REDACTED]")
            .field("write_seq", &self.write_seq)
            .field("read_seq", &self.read_seq)
            .field("buffered_rx_len", &self.buffered_rx_len())
            .field("consecutive_keepalives", &self.consecutive_keepalives)
            .field("rx_overflowed", &self.rx_overflowed)
            .finish()
    }
}

impl Drop for HapCodec {
    fn drop(&mut self) {
        self.rx_buf.zeroize();
    }
}

impl HapCodec {
    /// Initializes a `HapCodec` with explicit 32-byte outbound (`write_key`) and inbound (`read_key`) keys.
    pub fn new(write_key: &[u8; 32], read_key: &[u8; 32]) -> Self {
        Self {
            write_cipher: ChaCha20Poly1305::new(Key::from_slice(write_key)),
            read_cipher: ChaCha20Poly1305::new(Key::from_slice(read_key)),
            write_seq: 0,
            read_seq: 0,
            rx_buf: Vec::new(),
            rx_pos: 0,
            consecutive_keepalives: 0,
            rx_overflowed: false,
        }
    }

    /// Initializes a `HapCodec` for an RTSP control channel (`Control-Salt`).
    pub fn from_control_secret(shared_secret: &[u8]) -> Result<Self, CoreError> {
        let (mut write_key, mut read_key) = derive_hap_control_keys(shared_secret)?;
        let codec = Self::new(&write_key, &read_key);
        write_key.zeroize();
        read_key.zeroize();
        Ok(codec)
    }

    /// Initializes a `HapCodec` for an RTSP event channel (`Events-Salt`).
    pub fn from_event_secret(shared_secret: &[u8]) -> Result<Self, CoreError> {
        let (mut write_key, mut read_key) = derive_hap_event_keys(shared_secret)?;
        let codec = Self::new(&write_key, &read_key);
        write_key.zeroize();
        read_key.zeroize();
        Ok(codec)
    }

    /// Returns the current outbound sequence counter.
    pub fn write_seq(&self) -> u64 {
        self.write_seq
    }

    /// Returns the current inbound sequence counter.
    pub fn read_seq(&self) -> u64 {
        self.read_seq
    }

    /// Returns the number of unparsed inbound ciphertext bytes currently buffered.
    pub fn buffered_rx_len(&self) -> usize {
        self.rx_buf.len().saturating_sub(self.rx_pos)
    }

    /// Encrypts `plaintext` into one or more `<= 1024`-byte HAP AEAD frames.
    pub fn encrypt_bytes(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        if plaintext.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        self.encrypt_bytes_into(plaintext, &mut out)?;
        Ok(out)
    }

    /// Encrypts `plaintext` directly into `out` in-place with a single exact capacity reservation.
    #[inline]
    pub(crate) fn encrypt_bytes_into(
        &mut self,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CoreError> {
        out.clear();
        if plaintext.is_empty() {
            return Ok(());
        }
        let num_frames = plaintext.len().div_ceil(MAX_HAP_FRAME_LEN);
        out.reserve(plaintext.len() + num_frames * (2 + HAP_TAG_LEN));

        for chunk in plaintext.chunks(MAX_HAP_FRAME_LEN) {
            self.encrypt_single_frame(chunk, out)?;
        }
        Ok(())
    }

    /// Encrypts an authenticated 0-length HAP keepalive frame.
    pub fn encrypt_keepalive(&mut self) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::with_capacity(2 + HAP_TAG_LEN);
        self.encrypt_single_frame(&[], &mut out)?;
        Ok(out)
    }

    #[inline]
    fn encrypt_single_frame(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), CoreError> {
        let next_write_seq = self
            .write_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::Crypto("HAP write sequence counter exhausted".to_string()))?;
        let len_buf = (chunk.len() as u16).to_le_bytes();
        let nonce = make_hap_nonce(self.write_seq);

        let frame_start = out.len();
        out.reserve(2 + chunk.len() + HAP_TAG_LEN);
        out.extend_from_slice(&len_buf);
        let body_start = out.len();
        out.extend_from_slice(chunk);

        let tag = match self.write_cipher.encrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            &len_buf,
            &mut out[body_start..],
        ) {
            Ok(t) => t,
            Err(_) => {
                out.truncate(frame_start);
                return Err(CoreError::Crypto("HAP frame encryption failed".to_string()));
            }
        };

        self.write_seq = next_write_seq;
        out.extend_from_slice(tag.as_slice());
        Ok(())
    }

    /// Appends inbound wire ciphertext bytes to the codec's internal accumulator,
    /// enforcing [`MAX_HAP_RX_BUFFER_BYTES`] so unpolled callers cannot accumulate unbounded memory.
    ///
    /// If the buffer limit would be exceeded, the overflow is latched and reported as
    /// [`CoreError::ProtocolParse`] on the next [`HapCodec::poll_plaintext`] call.
    pub fn feed_ciphertext(&mut self, data: &[u8]) {
        if data.is_empty() || self.rx_overflowed {
            return;
        }
        if self.rx_pos > 0 {
            if self.rx_pos >= self.rx_buf.len() {
                self.rx_buf.clear();
                self.rx_pos = 0;
            } else if (self.rx_pos >= 4096 && self.rx_pos * 2 >= self.rx_buf.len())
                || self.rx_buf.len().saturating_add(data.len()) > MAX_HAP_RX_BUFFER_BYTES
            {
                let rem = self.rx_buf.len() - self.rx_pos;
                self.rx_buf.copy_within(self.rx_pos.., 0);
                self.rx_buf.truncate(rem);
                self.rx_pos = 0;
            }
        }
        if self.buffered_rx_len().saturating_add(data.len()) > MAX_HAP_RX_BUFFER_BYTES {
            self.rx_overflowed = true;
            self.rx_buf.zeroize();
            self.rx_buf.clear();
            self.rx_pos = 0;
            return;
        }
        self.rx_buf.extend_from_slice(data);
    }

    /// Appends inbound wire ciphertext bytes, returning an error immediately if
    /// [`MAX_HAP_RX_BUFFER_BYTES`] would be exceeded.
    pub fn try_feed_ciphertext(&mut self, data: &[u8]) -> Result<(), CoreError> {
        self.feed_ciphertext(data);
        if self.rx_overflowed {
            return Err(CoreError::ProtocolParse(format!(
                "HAP inbound ciphertext buffer exceeded {MAX_HAP_RX_BUFFER_BYTES} byte limit"
            )));
        }
        Ok(())
    }

    /// Decrypts and returns the next complete non-empty HAP plaintext frame.
    ///
    /// Valid authenticated 0-length keepalive frames are consumed and skipped transparently up to
    /// [`MAX_CONSECUTIVE_HAP_KEEPALIVES`] consecutive frames.
    /// Returns `Ok(None)` when more inbound bytes are required.
    pub fn poll_plaintext(&mut self) -> Result<Option<Vec<u8>>, CoreError> {
        if self.rx_overflowed {
            return Err(CoreError::ProtocolParse(format!(
                "HAP inbound ciphertext buffer exceeded {MAX_HAP_RX_BUFFER_BYTES} byte limit"
            )));
        }
        loop {
            let avail = self.rx_buf.len().saturating_sub(self.rx_pos);
            if avail < 2 {
                if self.rx_pos > 0 && avail == 0 {
                    self.rx_buf.clear();
                    self.rx_pos = 0;
                }
                return Ok(None);
            }
            let base = self.rx_pos;
            let len_buf = [self.rx_buf[base], self.rx_buf[base + 1]];
            let plain_len = u16::from_le_bytes(len_buf) as usize;
            if plain_len > MAX_HAP_FRAME_LEN {
                return Err(CoreError::ProtocolParse(format!(
                    "HAP frame length {plain_len} exceeds maximum allowed {MAX_HAP_FRAME_LEN} bytes"
                )));
            }

            let frame_total = 2 + plain_len + HAP_TAG_LEN;
            if avail < frame_total {
                return Ok(None);
            }

            let next_read_seq = self.read_seq.checked_add(1).ok_or_else(|| {
                CoreError::Crypto("HAP read sequence counter exhausted".to_string())
            })?;
            let nonce = make_hap_nonce(self.read_seq);
            let ct_end = base + 2 + plain_len;
            let tag_slice = &self.rx_buf[ct_end..base + frame_total];

            if plain_len == 0 {
                let mut empty = [];
                self.read_cipher
                    .decrypt_in_place_detached(
                        Nonce::from_slice(&nonce),
                        &len_buf,
                        &mut empty,
                        Tag::from_slice(tag_slice),
                    )
                    .map_err(|_| {
                        CoreError::Crypto(
                            "HAP ChaCha20-Poly1305 frame authentication/decryption failed"
                                .to_string(),
                        )
                    })?;
                self.read_seq = next_read_seq;
                self.rx_pos += frame_total;
                if self.rx_pos >= self.rx_buf.len() {
                    self.rx_buf.clear();
                    self.rx_pos = 0;
                }
                self.consecutive_keepalives = self.consecutive_keepalives.saturating_add(1);
                if self.consecutive_keepalives > MAX_CONSECUTIVE_HAP_KEEPALIVES {
                    return Err(CoreError::ProtocolParse(format!(
                        "exceeded maximum {MAX_CONSECUTIVE_HAP_KEEPALIVES} consecutive empty HAP keepalive frames"
                    )));
                }
                continue;
            }

            let mut plaintext = Vec::with_capacity(plain_len);
            plaintext.extend_from_slice(&self.rx_buf[base + 2..ct_end]);
            self.read_cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce),
                    &len_buf,
                    &mut plaintext,
                    Tag::from_slice(tag_slice),
                )
                .map_err(|_| {
                    CoreError::Crypto(
                        "HAP ChaCha20-Poly1305 frame authentication/decryption failed".to_string(),
                    )
                })?;

            self.read_seq = next_read_seq;
            self.consecutive_keepalives = 0;
            self.rx_pos += frame_total;
            if self.rx_pos >= self.rx_buf.len() {
                self.rx_buf.clear();
                self.rx_pos = 0;
            }

            return Ok(Some(plaintext));
        }
    }
}

/// Transitional `Read + Write` wrapper around [`HapCodec`] for legacy synchronous callers.
pub struct HapStream<S> {
    inner: S,
    codec: HapCodec,
    read_buf: Vec<u8>,
    read_pos: usize,
    tx_buf: Vec<u8>,
}

impl<S> fmt::Debug for HapStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HapStream")
            .field("codec", &self.codec)
            .field(
                "buffered_read_len",
                &self.read_buf.len().saturating_sub(self.read_pos),
            )
            .field("tx_buf_len", &self.tx_buf.len())
            .finish()
    }
}

impl<S> Drop for HapStream<S> {
    fn drop(&mut self) {
        self.read_buf.zeroize();
        self.tx_buf.zeroize();
    }
}

impl<S> HapStream<S> {
    /// Wraps `inner` with explicit 32-byte outbound (`write_key`) and inbound (`read_key`) keys.
    pub fn new(inner: S, write_key: &[u8; 32], read_key: &[u8; 32]) -> Self {
        Self {
            inner,
            codec: HapCodec::new(write_key, read_key),
            read_buf: Vec::new(),
            read_pos: 0,
            tx_buf: Vec::new(),
        }
    }

    /// Wraps an RTSP control connection using keys derived via HKDF-SHA-512 (`Control-Salt`).
    pub fn from_control_secret(inner: S, shared_secret: &[u8]) -> Result<Self, CoreError> {
        let (mut write_key, mut read_key) = derive_hap_control_keys(shared_secret)?;
        let stream = Self::new(inner, &write_key, &read_key);
        write_key.zeroize();
        read_key.zeroize();
        Ok(stream)
    }

    /// Wraps an RTSP event connection using keys derived via HKDF-SHA-512 (`Events-Salt`).
    pub fn from_event_secret(inner: S, shared_secret: &[u8]) -> Result<Self, CoreError> {
        let (mut write_key, mut read_key) = derive_hap_event_keys(shared_secret)?;
        let stream = Self::new(inner, &write_key, &read_key);
        write_key.zeroize();
        read_key.zeroize();
        Ok(stream)
    }

    /// Returns a shared reference to the underlying transport stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the underlying transport stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Returns the current outbound sequence counter.
    pub fn write_seq(&self) -> u64 {
        self.codec.write_seq()
    }

    /// Returns the current inbound sequence counter.
    pub fn read_seq(&self) -> u64 {
        self.codec.read_seq()
    }
}

impl<S: Write> HapStream<S> {
    /// Transmits an authenticated 0-length HAP frame (used as a keepalive probe).
    pub fn write_empty_frame(&mut self) -> io::Result<()> {
        let frame = self
            .codec
            .encrypt_keepalive()
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.inner.write_all(&frame)
    }
}

impl<S: Write> Write for HapStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.codec
            .encrypt_bytes_into(buf, &mut self.tx_buf)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.inner.write_all(&self.tx_buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<S: Read> Read for HapStream<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        while self.read_pos >= self.read_buf.len() {
            self.read_buf.zeroize();
            self.read_buf.clear();
            self.read_pos = 0;

            match self.codec.poll_plaintext() {
                Ok(Some(plaintext)) => {
                    self.read_buf = plaintext;
                    break;
                }
                Ok(None) => {
                    let mut tmp = [0u8; 2048];
                    let n = self.inner.read(&mut tmp)?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF while reading HAP frame",
                        ));
                    }
                    self.codec
                        .try_feed_ciphertext(&tmp[..n])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                }
                Err(e) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
                }
            }
        }

        let avail = self.read_buf.len() - self.read_pos;
        let take = avail.min(out.len());
        out[..take].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
        self.read_pos += take;
        Ok(take)
    }
}

#[inline]
fn make_hap_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&seq.to_le_bytes());
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hap_codec_multiblock_partial_feeding_keepalive_and_tamper() {
        let secret = [0xCDu8; 32];
        let mut sender = HapCodec::from_control_secret(&secret).expect("sender codec");
        let (c2s, s2c) = derive_hap_control_keys(&secret).expect("control keys");
        let mut receiver = HapCodec::new(&s2c, &c2s);

        let keepalive = sender.encrypt_keepalive().expect("keepalive");
        let payload: Vec<u8> = (0..2548).map(|i| ((i * 31) & 0xFF) as u8).collect();
        let encrypted = sender.encrypt_bytes(&payload).expect("encrypt multi-block");
        assert_eq!(sender.write_seq(), 4); // 1 keepalive + 3 frames (1024 + 1024 + 500)

        let mut wire = Vec::new();
        wire.extend_from_slice(&keepalive);
        wire.extend_from_slice(&encrypted);

        // Feed in odd 7-byte chunks to verify partial frame accumulation
        let mut recovered = Vec::new();
        for chunk in wire.chunks(7) {
            receiver.feed_ciphertext(chunk);
            while let Some(pt) = receiver.poll_plaintext().expect("decrypt chunk") {
                recovered.extend_from_slice(&pt);
            }
        }
        assert_eq!(recovered, payload);
        assert_eq!(receiver.read_seq(), 4);
        assert_eq!(receiver.buffered_rx_len(), 0);

        // Tamper 1 bit in tag of a fresh frame and verify rejection
        let mut sender2 = HapCodec::from_control_secret(&secret).expect("s2");
        let mut receiver2 = HapCodec::new(&s2c, &c2s);
        let mut bad = sender2.encrypt_bytes(b"hello airplay2").expect("enc");
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        receiver2.feed_ciphertext(&bad);
        assert!(matches!(
            receiver2.poll_plaintext(),
            Err(CoreError::Crypto(_))
        ));
        assert_eq!(receiver2.read_seq(), 0);
    }

    #[test]
    fn test_hap_codec_rejects_sequence_counter_exhaustion() {
        let mut sender = HapCodec::new(&[1u8; 32], &[2u8; 32]);
        sender.write_seq = u64::MAX;
        assert!(matches!(
            sender.encrypt_bytes(b"hello"),
            Err(CoreError::Crypto(_))
        ));
        assert!(matches!(
            sender.encrypt_keepalive(),
            Err(CoreError::Crypto(_))
        ));

        let mut receiver = HapCodec::new(&[2u8; 32], &[1u8; 32]);
        receiver.read_seq = u64::MAX;
        let frame = [0u8; 2 + HAP_TAG_LEN];
        receiver.feed_ciphertext(&frame);
        assert!(matches!(
            receiver.poll_plaintext(),
            Err(CoreError::Crypto(_))
        ));
        assert_eq!(receiver.read_seq(), u64::MAX);
    }

    #[test]
    fn test_hap_codec_rejects_oversized_frame_length() {
        let mut codec = HapCodec::new(&[1u8; 32], &[2u8; 32]);
        let bad_hdr = ((MAX_HAP_FRAME_LEN + 1) as u16).to_le_bytes();
        codec.feed_ciphertext(&bad_hdr);
        assert!(matches!(
            codec.poll_plaintext(),
            Err(CoreError::ProtocolParse(_))
        ));
    }

    #[test]
    fn test_hap_caps_consecutive_keepalives_rx_buffer_and_redacts_debug() {
        use std::io::Cursor;

        let secret = [0x44u8; 32];
        let mut sender = HapCodec::from_control_secret(&secret).expect("sender");
        let (c2s, s2c) = derive_hap_control_keys(&secret).expect("keys");
        let mut receiver = HapCodec::new(&s2c, &c2s);

        // 1. Redacted Debug on HapCodec & HapStream
        let codec_dbg = format!("{receiver:?}");
        assert!(codec_dbg.contains("[REDACTED]"));
        let stream_dbg = format!(
            "{:?}",
            HapStream::new(Cursor::new(Vec::<u8>::new()), &c2s, &s2c)
        );
        assert!(stream_dbg.contains("[REDACTED]"));

        // 2. 64 consecutive keepalives followed by a real frame succeeds and resets counter.
        let mut wire_ok = Vec::new();
        for _ in 0..MAX_CONSECUTIVE_HAP_KEEPALIVES {
            wire_ok.extend_from_slice(&sender.encrypt_keepalive().expect("keepalive"));
        }
        wire_ok.extend_from_slice(&sender.encrypt_bytes(b"ok").expect("data"));
        receiver.feed_ciphertext(&wire_ok);
        assert_eq!(
            receiver.poll_plaintext().expect("decrypt"),
            Some(b"ok".to_vec())
        );

        // 3. 65 consecutive empty keepalives must fail both HapCodec and HapStream::read!
        let mut sender_flood = HapCodec::from_control_secret(&secret).expect("sender flood");
        let mut wire_flood = Vec::new();
        for _ in 0..=MAX_CONSECUTIVE_HAP_KEEPALIVES {
            wire_flood.extend_from_slice(&sender_flood.encrypt_keepalive().expect("keepalive"));
        }
        let mut recv_codec = HapCodec::new(&s2c, &c2s);
        recv_codec.feed_ciphertext(&wire_flood);
        assert!(matches!(
            recv_codec.poll_plaintext(),
            Err(CoreError::ProtocolParse(_))
        ));

        let mut recv_stream = HapStream::new(Cursor::new(wire_flood), &s2c, &c2s);
        let mut out = [0u8; 16];
        let err = recv_stream
            .read(&mut out)
            .expect_err("HapStream::read must abort after >64 consecutive keepalives");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 4. Unpolled feed_ciphertext exceeding MAX_HAP_RX_BUFFER_BYTES bounds memory and errors on poll.
        let mut unpolled = HapCodec::new(&[1u8; 32], &[2u8; 32]);
        let chunk = vec![0xAAu8; 1024 * 1024];
        for _ in 0..10 {
            unpolled.feed_ciphertext(&chunk);
        }
        assert!(unpolled.buffered_rx_len() <= MAX_HAP_RX_BUFFER_BYTES);
        assert!(matches!(
            unpolled.poll_plaintext(),
            Err(CoreError::ProtocolParse(_))
        ));
    }
}
