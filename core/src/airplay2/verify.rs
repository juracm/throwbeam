// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! HomeKit Accessory Protocol (HAP) X25519 + Ed25519 `Pair-Verify` (`V1`–`V4`) state machine.

use std::collections::VecDeque;
use std::fmt;
use std::io::{Read, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
use crate::airplay2::http::{HttpByteDecoder, HttpMessage};
use crate::airplay2::srp::{
    build_http_post_tlv, check_tlv_error, post_tlv_over_stream, require_tlv_state,
    signing_key_from_hex, DeviceCredential,
};
use crate::airplay2::tlv8::{
    decode_tlv8, encode_tlv8, TlvItem, TLV_ENCRYPTED_DATA, TLV_IDENTIFIER, TLV_PUBLIC_KEY,
    TLV_SIGNATURE, TLV_STATE,
};
use crate::error::CoreError;
use crate::hex::decode_hex_exact;
use crate::sans_io::{OsRng, RngSource};

/// Cryptographic key material produced by a successful HomeKit HAP `Pair-Verify` (`V1`–`V4`) exchange.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyResult {
    /// 32-byte X25519 Diffie-Hellman shared secret.
    pub shared_secret: [u8; 32],
    /// 32-byte outbound HAP control encryption key (`Control-Write-Encryption-Key`).
    pub write_key: [u8; 32],
    /// 32-byte inbound HAP control decryption key (`Control-Read-Encryption-Key`).
    pub read_key: [u8; 32],
}

impl fmt::Debug for VerifyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyResult")
            .field("shared_secret", &"[REDACTED]")
            .field("write_key", &"[REDACTED]")
            .field("read_key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for VerifyResult {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
        self.write_key.zeroize();
        self.read_key.zeroize();
    }
}

/// State of the `sans-I/O` [`PairVerifyMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairVerifyState {
    Init,
    WaitingV2,
    WaitingV4,
    Completed,
    Failed(String),
}

/// Terminal outcome of [`PairVerifyMachine`], including any trailing post-HTTP HAP bytes
/// already buffered on the socket boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairVerifyOutcome {
    pub verify: VerifyResult,
    pub trailing_rx_bytes: Vec<u8>,
}

/// Pure `sans-I/O` HomeKit HAP `Pair-Verify` (`V1`–`V4`) state machine.
pub struct PairVerifyMachine {
    host_header: String,
    credential: DeviceCredential,
    state: PairVerifyState,
    client_secret: Option<StaticSecret>,
    client_pub_bytes: [u8; 32],
    shared_secret: Option<[u8; 32]>,
    http_decoder: HttpByteDecoder,
    tx_queue: VecDeque<Vec<u8>>,
}

impl fmt::Debug for PairVerifyMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairVerifyMachine")
            .field("host_header", &self.host_header)
            .field("credential", &self.credential)
            .field("state", &self.state)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("has_shared_secret", &self.shared_secret.is_some())
            .finish()
    }
}

impl Drop for PairVerifyMachine {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
    }
}

impl PairVerifyMachine {
    pub fn new(host_header: impl Into<String>, credential: DeviceCredential) -> Self {
        Self {
            host_header: host_header.into(),
            credential,
            state: PairVerifyState::Init,
            client_secret: None,
            client_pub_bytes: [0u8; 32],
            shared_secret: None,
            http_decoder: HttpByteDecoder::new(),
            tx_queue: VecDeque::new(),
        }
    }

    pub fn state(&self) -> &PairVerifyState {
        &self.state
    }

    /// Starts `Pair-Verify` by generating an ephemeral X25519 keypair via `rng` and queuing `V1`.
    pub fn start(&mut self, rng: &mut dyn RngSource) -> Result<(), CoreError> {
        if !matches!(self.state, PairVerifyState::Init) {
            return Err(CoreError::Unsupported(
                "PairVerifyMachine::start called in non-Init state".to_string(),
            ));
        }
        let mut ephemeral_bytes = [0u8; 32];
        rng.fill_bytes(&mut ephemeral_bytes)?;

        let client_secret = StaticSecret::from(ephemeral_bytes);
        ephemeral_bytes.zeroize();
        let client_pub = PublicKey::from(&client_secret);
        let client_pub_bytes = client_pub.to_bytes();

        let v1_body = encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 1),
            TlvItem::new(TLV_PUBLIC_KEY, client_pub_bytes.to_vec()),
        ]);
        self.tx_queue.push_back(build_http_post_tlv(
            &self.host_header,
            "/pair-verify",
            &v1_body,
        ));
        self.client_secret = Some(client_secret);
        self.client_pub_bytes = client_pub_bytes;
        self.state = PairVerifyState::WaitingV2;
        Ok(())
    }

    /// Feeds inbound TCP bytes from the receiver.
    ///
    /// Returns `Ok(Some(PairVerifyOutcome))` upon completing `V4`, with `trailing_rx_bytes`
    /// containing any immediately-following HAP ciphertext bytes for `HapCodec`.
    pub fn handle_rx(&mut self, data: &[u8]) -> Result<Option<PairVerifyOutcome>, CoreError> {
        self.http_decoder.feed(data);

        loop {
            let msg = match self.http_decoder.next_message() {
                Ok(Some(msg)) => msg,
                Ok(None) => break,
                Err(e) => {
                    if matches!(
                        self.state,
                        PairVerifyState::WaitingV2 | PairVerifyState::WaitingV4
                    ) {
                        self.state = PairVerifyState::Failed(e.to_string());
                    }
                    return Err(e);
                }
            };

            match self.handle_rx_message(msg) {
                Ok(Some(outcome)) => return Ok(Some(outcome)),
                Ok(None) => {}
                Err(e) => {
                    if matches!(
                        self.state,
                        PairVerifyState::WaitingV2 | PairVerifyState::WaitingV4
                    ) {
                        self.state = PairVerifyState::Failed(e.to_string());
                    }
                    return Err(e);
                }
            }
        }

        Ok(None)
    }

    fn handle_rx_message(
        &mut self,
        msg: HttpMessage,
    ) -> Result<Option<PairVerifyOutcome>, CoreError> {
        let status = msg.status_code.unwrap_or(0);
        match self.state {
            PairVerifyState::WaitingV2 => {
                if status != 200 {
                    let hint = match status {
                        401 | 403 | 470 => {
                            " (stored pairing credentials were rejected; re-pair with an on-screen PIN)"
                        }
                        _ => "",
                    };
                    return Err(CoreError::PairingFailed(format!(
                        "POST /pair-verify V2 returned HTTP status {status}{hint}"
                    )));
                }
                let v2_tlv = decode_tlv8(&msg.body)?;
                check_tlv_error("Pair-Verify V2", &v2_tlv)?;
                require_tlv_state("Pair-Verify V2", &v2_tlv, 2)?;

                let client_secret = self.client_secret.take().ok_or_else(|| {
                    CoreError::PairingFailed("missing ephemeral X25519 secret in V2".to_string())
                })?;

                let (shared_secret, v3_body) = verify_v2_and_build_v3(
                    &self.credential,
                    &client_secret,
                    &self.client_pub_bytes,
                    &v2_tlv,
                )?;

                self.shared_secret = Some(shared_secret);
                self.tx_queue.push_back(build_http_post_tlv(
                    &self.host_header,
                    "/pair-verify",
                    &v3_body,
                ));
                self.state = PairVerifyState::WaitingV4;
                Ok(None)
            }
            PairVerifyState::WaitingV4 => {
                if status != 200 {
                    let hint = match status {
                        401 | 403 | 470 => {
                            " (stored pairing credentials were rejected; re-pair with an on-screen PIN)"
                        }
                        _ => "",
                    };
                    return Err(CoreError::PairingFailed(format!(
                        "POST /pair-verify V4 returned HTTP status {status}{hint}"
                    )));
                }
                let v4_tlv = decode_tlv8(&msg.body)?;
                check_tlv_error("Pair-Verify V4", &v4_tlv)?;
                require_tlv_state("Pair-Verify V4", &v4_tlv, 4)?;

                let shared_secret = self.shared_secret.take().ok_or_else(|| {
                    CoreError::PairingFailed("missing shared secret in V4".to_string())
                })?;
                let (write_key, read_key) = derive_hap_control_keys(&shared_secret)?;
                let trailing_rx_bytes = self.http_decoder.take_remaining();
                self.state = PairVerifyState::Completed;
                Ok(Some(PairVerifyOutcome {
                    verify: VerifyResult {
                        shared_secret,
                        write_key,
                        read_key,
                    },
                    trailing_rx_bytes,
                }))
            }
            ref other => Err(CoreError::Unsupported(format!(
                "PairVerifyMachine received HTTP message in unexpected state {other:?}"
            ))),
        }
    }

    pub fn poll_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }
}

fn verify_v2_and_build_v3(
    credential: &DeviceCredential,
    client_secret: &StaticSecret,
    client_pub_bytes: &[u8; 32],
    v2_tlv: &std::collections::BTreeMap<u8, Vec<u8>>,
) -> Result<([u8; 32], Vec<u8>), CoreError> {
    require_tlv_state("Pair-Verify V2", v2_tlv, 2)?;

    let server_pub_vec = v2_tlv.get(&TLV_PUBLIC_KEY).ok_or_else(|| {
        CoreError::PairingFailed("Pair-Verify V2 missing server X25519 public key".to_string())
    })?;
    if server_pub_vec.len() != 32 {
        return Err(CoreError::PairingFailed(format!(
            "Pair-Verify V2 server public key length {} (expected 32)",
            server_pub_vec.len()
        )));
    }
    let mut server_pub_bytes = [0u8; 32];
    server_pub_bytes.copy_from_slice(server_pub_vec);

    let v2_enc = v2_tlv.get(&TLV_ENCRYPTED_DATA).ok_or_else(|| {
        CoreError::PairingFailed("Pair-Verify V2 missing encrypted data".to_string())
    })?;

    let shared = client_secret.diffie_hellman(&PublicKey::from(server_pub_bytes));
    if !shared.was_contributory() {
        return Err(CoreError::PairingFailed(
            "Pair-Verify V2 rejected non-contributory X25519 server public key".to_string(),
        ));
    }
    let shared_secret = shared.to_bytes();

    let mut verify_key = hkdf_sha512_32(
        &shared_secret,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    )?;

    let aead = ChaCha20Poly1305::new(Key::from_slice(&verify_key));
    verify_key.zeroize();
    let v2_nonce = *b"\x00\x00\x00\x00PV-Msg02";
    let v2_plain = aead
        .decrypt(
            Nonce::from_slice(&v2_nonce),
            Payload {
                msg: v2_enc,
                aad: &[],
            },
        )
        .map_err(|_| {
            CoreError::IdentityVerificationMismatch(
                "Pair-Verify V2 AEAD decryption failed (receiver response tampered or incompatible; refusing silent downgrade)"
                    .to_string(),
            )
        })?;

    let v2_sub = decode_tlv8(&v2_plain)?;
    let atv_id = v2_sub.get(&TLV_IDENTIFIER).ok_or_else(|| {
        CoreError::PairingFailed("Pair-Verify V2 sub-TLV missing identifier".to_string())
    })?;
    let atv_sig_vec = v2_sub.get(&TLV_SIGNATURE).ok_or_else(|| {
        CoreError::PairingFailed("Pair-Verify V2 sub-TLV missing signature".to_string())
    })?;
    if atv_sig_vec.len() != 64 {
        return Err(CoreError::PairingFailed(format!(
            "Pair-Verify V2 signature length {} (expected 64)",
            atv_sig_vec.len()
        )));
    }

    let device_ltpk = decode_hex_exact::<32>(&credential.device_ltpk_hex).map_err(|e| {
        CoreError::PairingFailed(format!("invalid device_ltpk_hex in credentials: {e}"))
    })?;
    let verifying_key = VerifyingKey::from_bytes(&device_ltpk).map_err(|e| {
        CoreError::PairingFailed(format!("invalid receiver Ed25519 public key: {e}"))
    })?;

    let mut atv_sig_arr = [0u8; 64];
    atv_sig_arr.copy_from_slice(atv_sig_vec);
    let atv_sig = Signature::from_bytes(&atv_sig_arr);

    let mut verify_msg = Vec::with_capacity(32 + atv_id.len() + 32);
    verify_msg.extend_from_slice(&server_pub_bytes);
    verify_msg.extend_from_slice(atv_id);
    verify_msg.extend_from_slice(client_pub_bytes);

    verifying_key
        .verify_strict(&verify_msg, &atv_sig)
        .map_err(|e| {
            CoreError::IdentityVerificationMismatch(format!(
                "Pair-Verify V2 receiver Ed25519 signature verification failed ({e}): receiver identity key does not match stored credential (possible active LAN MitM or factory reset; refusing silent downgrade)"
            ))
        })?;

    let client_signing_key = signing_key_from_hex(&credential.client_ltsk_hex)?;
    let mut client_sig_msg = Vec::with_capacity(32 + credential.client_uuid.len() + 32);
    client_sig_msg.extend_from_slice(client_pub_bytes);
    client_sig_msg.extend_from_slice(credential.client_uuid.as_bytes());
    client_sig_msg.extend_from_slice(&server_pub_bytes);
    let client_sig = client_signing_key.sign(&client_sig_msg);

    let v3_sub = encode_tlv8(&[
        TlvItem::new(TLV_IDENTIFIER, credential.client_uuid.as_bytes().to_vec()),
        TlvItem::new(TLV_SIGNATURE, client_sig.to_bytes().to_vec()),
    ]);

    let v3_nonce = *b"\x00\x00\x00\x00PV-Msg03";
    let v3_enc = aead
        .encrypt(
            Nonce::from_slice(&v3_nonce),
            Payload {
                msg: &v3_sub,
                aad: &[],
            },
        )
        .map_err(|_| CoreError::Crypto("Pair-Verify V3 AEAD encryption failed".to_string()))?;

    let v3_body = encode_tlv8(&[
        TlvItem::byte(TLV_STATE, 3),
        TlvItem::new(TLV_ENCRYPTED_DATA, v3_enc),
    ]);

    Ok((shared_secret, v3_body))
}

/// Transitional synchronous HomeKit HAP Pair-Verify client (`V1`–`V4`).
#[deprecated(
    since = "0.1.0",
    note = "Use sans-I/O AirPlay2Session (with TokioAirPlay2Client) or PairVerifyMachine instead"
)]
pub struct PairVerifyClient<'a> {
    pub host: String,
    pub port: u16,
    pub credential: &'a DeviceCredential,
}

#[allow(deprecated)]
impl<'a> PairVerifyClient<'a> {
    pub fn new(host: impl Into<String>, port: u16, credential: &'a DeviceCredential) -> Self {
        Self {
            host: host.into(),
            port,
            credential,
        }
    }

    /// Executes `V1`–`V4` directly over an open stream so the caller can immediately upgrade that
    /// exact socket to [`crate::airplay2::hap::HapStream`] using `write_key` and `read_key`.
    pub fn verify_over_stream<S: Read + Write>(
        &self,
        stream: &mut S,
    ) -> Result<VerifyResult, CoreError> {
        let mut ephemeral_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut ephemeral_bytes)?;
        let res = self.verify_over_stream_with_ephemeral(stream, ephemeral_bytes);
        ephemeral_bytes.zeroize();
        res
    }

    /// Deterministic variant of [`PairVerifyClient::verify_over_stream`] accepting explicit 32-byte
    /// X25519 ephemeral secret material (used for reproducible test vectors).
    pub fn verify_over_stream_with_ephemeral<S: Read + Write>(
        &self,
        stream: &mut S,
        mut ephemeral_secret_bytes: [u8; 32],
    ) -> Result<VerifyResult, CoreError> {
        let host_header = format!("{}:{}", self.host, self.port);

        let client_secret = StaticSecret::from(ephemeral_secret_bytes);
        ephemeral_secret_bytes.zeroize();
        let client_pub_bytes = PublicKey::from(&client_secret).to_bytes();

        let v1_body = encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 1),
            TlvItem::new(TLV_PUBLIC_KEY, client_pub_bytes.to_vec()),
        ]);
        let v2_tlv = post_tlv_over_stream(stream, &host_header, "/pair-verify", &v1_body)?;
        check_tlv_error("Pair-Verify V2", &v2_tlv)?;
        require_tlv_state("Pair-Verify V2", &v2_tlv, 2)?;

        let (shared_secret, v3_body) =
            verify_v2_and_build_v3(self.credential, &client_secret, &client_pub_bytes, &v2_tlv)?;

        let v4_tlv = post_tlv_over_stream(stream, &host_header, "/pair-verify", &v3_body)?;
        check_tlv_error("Pair-Verify V4", &v4_tlv)?;
        require_tlv_state("Pair-Verify V4", &v4_tlv, 4)?;

        let (write_key, read_key) = derive_hap_control_keys(&shared_secret)?;

        Ok(VerifyResult {
            shared_secret,
            write_key,
            read_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airplay2::hap::HapCodec;
    use crate::hex::encode_hex;
    use crate::sans_io::DeterministicRng;
    use ed25519_dalek::SigningKey;

    fn extract_http_body(raw_req: &[u8]) -> Vec<u8> {
        let mut dec = HttpByteDecoder::new();
        dec.feed(raw_req);
        dec.next_message().expect("http").expect("msg").body
    }

    fn http_tlv_ok(body: &[u8]) -> Vec<u8> {
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/pairing+tlv8\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn make_test_cred() -> (DeviceCredential, SigningKey) {
        let atv_ed = SigningKey::from_bytes(&[0x31u8; 32]);
        let client_ed = SigningKey::from_bytes(&[0x61u8; 32]);
        let cred = DeviceCredential {
            device_id: "AA:BB:CC:DD:EE:01".to_string(),
            device_name: "Mock Apple TV".to_string(),
            client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            client_ltsk_hex: encode_hex(&client_ed.to_bytes()),
            client_ltpk_hex: encode_hex(client_ed.verifying_key().as_bytes()),
            device_ltpk_hex: encode_hex(atv_ed.verifying_key().as_bytes()),
            paired_at_unix: 1_760_000_000,
        };
        (cred, atv_ed)
    }

    #[test]
    fn test_pair_verify_machine_v1_v4_and_hap_upgrade_boundary() {
        let (cred, atv_ed) = make_test_cred();
        let mut rng = DeterministicRng::new(0xABCD_1234_5678_EF01);
        let mut machine = PairVerifyMachine::new("192.0.2.55:7000", cred.clone());
        machine.start(&mut rng).expect("start");
        assert_eq!(machine.state(), &PairVerifyState::WaitingV2);

        let v1_req = machine.poll_tx().expect("V1");
        let v1_tlv = decode_tlv8(&extract_http_body(&v1_req)).expect("v1 tlv");
        let mut cli_xpub = [0u8; 32];
        cli_xpub.copy_from_slice(v1_tlv.get(&TLV_PUBLIC_KEY).expect("v1 public key"));

        let srv_xsec = StaticSecret::from([0x99u8; 32]);
        let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
        let shared = srv_xsec
            .diffie_hellman(&PublicKey::from(cli_xpub))
            .to_bytes();
        let vkey = hkdf_sha512_32(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("vkey");
        let vaead = ChaCha20Poly1305::new(Key::from_slice(&vkey));

        let mut v2_msg = Vec::new();
        v2_msg.extend_from_slice(&srv_xpub);
        v2_msg.extend_from_slice(cred.device_id.as_bytes());
        v2_msg.extend_from_slice(&cli_xpub);
        let v2_sig = atv_ed.sign(&v2_msg);

        let v2_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, cred.device_id.as_bytes().to_vec()),
            TlvItem::new(TLV_SIGNATURE, v2_sig.to_bytes().to_vec()),
        ]);
        let v2_enc = vaead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                Payload {
                    msg: &v2_sub,
                    aad: &[],
                },
            )
            .expect("v2 encrypt");
        let v2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
            TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
        ]));

        // Feed V2 in small chunks
        for chunk in v2_http.chunks(19) {
            assert!(machine.handle_rx(chunk).expect("v2 chunk").is_none());
        }
        assert_eq!(machine.state(), &PairVerifyState::WaitingV4);

        let v3_req = machine.poll_tx().expect("V3");
        let v3_tlv = decode_tlv8(&extract_http_body(&v3_req)).expect("v3 tlv");
        let v3_plain = vaead
            .decrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg03"),
                Payload {
                    msg: v3_tlv.get(&TLV_ENCRYPTED_DATA).expect("v3 enc data"),
                    aad: &[],
                },
            )
            .expect("v3 decrypt");
        let v3_sub = decode_tlv8(&v3_plain).expect("v3 sub tlv");
        assert_eq!(
            v3_sub.get(&TLV_IDENTIFIER).expect("v3 identifier"),
            cred.client_uuid.as_bytes()
        );

        // V4 HTTP response followed immediately by a HAP-encrypted RTSP frame
        let (c2s, s2c) = derive_hap_control_keys(&shared).expect("hap keys");
        let mut srv_hap = HapCodec::new(&s2c, &c2s);
        let first_hap_frame = srv_hap
            .encrypt_bytes(b"RTSP/1.0 200 OK\r\n")
            .expect("hap encrypt");

        let mut v4_plus_hap = http_tlv_ok(&encode_tlv8(&[TlvItem::byte(TLV_STATE, 4)]));
        v4_plus_hap.extend_from_slice(&first_hap_frame);

        let outcome = machine
            .handle_rx(&v4_plus_hap)
            .expect("V4 ok")
            .expect("completed");
        assert_eq!(machine.state(), &PairVerifyState::Completed);
        assert_eq!(outcome.verify.shared_secret, shared);
        assert_eq!(outcome.verify.write_key, c2s);
        assert_eq!(outcome.verify.read_key, s2c);
        assert_eq!(outcome.trailing_rx_bytes, first_hap_frame);

        // Feed trailing bytes directly into HapCodec to prove seamless HTTP -> HAP upgrade
        let mut cli_hap = HapCodec::new(&outcome.verify.write_key, &outcome.verify.read_key);
        cli_hap.feed_ciphertext(&outcome.trailing_rx_bytes);
        let decoded = cli_hap
            .poll_plaintext()
            .expect("hap decrypt")
            .expect("frame");
        assert_eq!(decoded, b"RTSP/1.0 200 OK\r\n");
    }

    #[test]
    fn test_pair_verify_machine_rejects_tampered_v2_signature() {
        let (cred, atv_ed) = make_test_cred();
        let mut rng = DeterministicRng::new(0x5555_6666_7777_8888);
        let mut machine = PairVerifyMachine::new("192.0.2.55:7000", cred.clone());
        machine.start(&mut rng).expect("start");

        let v1_req = machine.poll_tx().expect("V1");
        let v1_tlv = decode_tlv8(&extract_http_body(&v1_req)).expect("v1 tlv");
        let mut cli_xpub = [0u8; 32];
        cli_xpub.copy_from_slice(v1_tlv.get(&TLV_PUBLIC_KEY).expect("v1 public key"));

        let srv_xsec = StaticSecret::from([0x77u8; 32]);
        let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
        let shared = srv_xsec
            .diffie_hellman(&PublicKey::from(cli_xpub))
            .to_bytes();
        let vkey = hkdf_sha512_32(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("vkey");
        let vaead = ChaCha20Poly1305::new(Key::from_slice(&vkey));

        let mut v2_msg = Vec::new();
        v2_msg.extend_from_slice(&srv_xpub);
        v2_msg.extend_from_slice(cred.device_id.as_bytes());
        v2_msg.extend_from_slice(&cli_xpub);
        let mut sig_bytes = atv_ed.sign(&v2_msg).to_bytes();
        sig_bytes[0] ^= 0xFF; // Tamper Ed25519 signature

        let v2_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, cred.device_id.as_bytes().to_vec()),
            TlvItem::new(TLV_SIGNATURE, sig_bytes.to_vec()),
        ]);
        let v2_enc = vaead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                Payload {
                    msg: &v2_sub,
                    aad: &[],
                },
            )
            .expect("v2 encrypt");
        let v2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
            TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
        ]));

        assert!(matches!(
            machine.handle_rx(&v2_http),
            Err(CoreError::IdentityVerificationMismatch(_))
        ));
        assert!(matches!(machine.state(), PairVerifyState::Failed(_)));
    }

    #[test]
    fn test_pair_verify_machine_transitions_to_failed_on_v2_and_v4_tlv_error() {
        use crate::airplay2::tlv8::{TLV_ERROR, TLV_ERR_AUTHENTICATION};

        // V2 TLV_ERROR
        let (cred, atv_ed) = make_test_cred();
        let mut rng = DeterministicRng::new(0x1010_2020_3030_4040);
        let mut m_v2 = PairVerifyMachine::new("192.0.2.55:7000", cred.clone());
        m_v2.start(&mut rng).expect("start");
        let _ = m_v2.poll_tx().expect("V1");
        let v2_err = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::byte(TLV_ERROR, TLV_ERR_AUTHENTICATION),
        ]));
        assert!(matches!(
            m_v2.handle_rx(&v2_err),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(m_v2.state(), PairVerifyState::Failed(_)));

        // V4 TLV_ERROR
        let mut m_v4 = PairVerifyMachine::new("192.0.2.55:7000", cred.clone());
        m_v4.start(&mut rng).expect("start");
        let v1_req = m_v4.poll_tx().expect("V1");
        let v1_tlv = decode_tlv8(&extract_http_body(&v1_req)).expect("v1 tlv");
        let mut cli_xpub = [0u8; 32];
        cli_xpub.copy_from_slice(v1_tlv.get(&TLV_PUBLIC_KEY).expect("v1 public key"));

        let srv_xsec = StaticSecret::from([0x88u8; 32]);
        let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
        let shared = srv_xsec
            .diffie_hellman(&PublicKey::from(cli_xpub))
            .to_bytes();
        let vkey = hkdf_sha512_32(
            &shared,
            b"Pair-Verify-Encrypt-Salt",
            b"Pair-Verify-Encrypt-Info",
        )
        .expect("vkey");
        let vaead = ChaCha20Poly1305::new(Key::from_slice(&vkey));

        let mut v2_msg = Vec::new();
        v2_msg.extend_from_slice(&srv_xpub);
        v2_msg.extend_from_slice(cred.device_id.as_bytes());
        v2_msg.extend_from_slice(&cli_xpub);
        let v2_sig = atv_ed.sign(&v2_msg);
        let v2_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, cred.device_id.as_bytes().to_vec()),
            TlvItem::new(TLV_SIGNATURE, v2_sig.to_bytes().to_vec()),
        ]);
        let v2_enc = vaead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                Payload {
                    msg: &v2_sub,
                    aad: &[],
                },
            )
            .expect("v2 encrypt");
        let v2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
            TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
        ]));
        assert!(m_v4.handle_rx(&v2_http).expect("v2 ok").is_none());
        assert_eq!(m_v4.state(), &PairVerifyState::WaitingV4);

        let v4_err = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::byte(TLV_ERROR, TLV_ERR_AUTHENTICATION),
        ]));
        assert!(matches!(
            m_v4.handle_rx(&v4_err),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(m_v4.state(), PairVerifyState::Failed(_)));
    }

    #[test]
    fn test_pair_verify_rejects_low_order_x25519_key_strict_tlv_state_and_redacts_debug() {
        use crate::airplay2::tlv8::TLV_ERROR;

        // 1. Redacted Debug on VerifyResult must never expose raw key bytes.
        let vr = VerifyResult {
            shared_secret: [0xA1; 32],
            write_key: [0xB2; 32],
            read_key: [0xC3; 32],
        };
        let dbg = format!("{vr:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("161")); // 0xA1
        assert!(!dbg.contains("178")); // 0xB2
        assert!(!dbg.contains("195")); // 0xC3

        // 2. Low-order X25519 points (all-zero and order-8 point) must be rejected by !was_contributory().
        let low_order_keys: [[u8; 32]; 2] = [
            [0u8; 32],
            [
                0xE0, 0xEB, 0x7A, 0x7C, 0x3B, 0x41, 0xB8, 0xAE, 0x16, 0x56, 0xE3, 0xFA, 0xF1, 0x9F,
                0xC4, 0x6A, 0xDA, 0x09, 0x8D, 0xEB, 0x9C, 0x32, 0xB1, 0xFD, 0x86, 0x62, 0x05, 0x16,
                0x5F, 0x49, 0xB8, 0x00,
            ],
        ];
        for bad_pub in low_order_keys {
            let (cred, _) = make_test_cred();
            let mut rng = DeterministicRng::new(0x1111_2222_3333_4444);
            let mut machine = PairVerifyMachine::new("192.0.2.55:7000", cred);
            machine.start(&mut rng).expect("start");
            let _ = machine.poll_tx().expect("V1");
            let v2_bad = http_tlv_ok(&encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 2),
                TlvItem::new(TLV_PUBLIC_KEY, bad_pub.to_vec()),
                TlvItem::new(TLV_ENCRYPTED_DATA, vec![0xAA; 32]),
            ]));
            let err = machine
                .handle_rx(&v2_bad)
                .expect_err("low-order X25519 key must be rejected");
            assert!(
                err.to_string().contains("non-contributory"),
                "expected non-contributory error, got: {err}"
            );
        }

        // 3. V2 rejects empty TLV_ERROR (0x07 0x00), missing TLV_STATE, wrong TLV_STATE, and 2-byte TLV_STATE.
        for bad_v2_items in [
            vec![TlvItem::byte(TLV_STATE, 2), TlvItem::new(TLV_ERROR, vec![])],
            vec![
                TlvItem::new(TLV_PUBLIC_KEY, vec![0x42; 32]),
                TlvItem::new(TLV_ENCRYPTED_DATA, vec![0x42; 32]),
            ],
            vec![
                TlvItem::byte(TLV_STATE, 3),
                TlvItem::new(TLV_PUBLIC_KEY, vec![0x42; 32]),
                TlvItem::new(TLV_ENCRYPTED_DATA, vec![0x42; 32]),
            ],
            vec![
                TlvItem::new(TLV_STATE, vec![2, 0]),
                TlvItem::new(TLV_PUBLIC_KEY, vec![0x42; 32]),
                TlvItem::new(TLV_ENCRYPTED_DATA, vec![0x42; 32]),
            ],
        ] {
            let (cred, _) = make_test_cred();
            let mut rng = DeterministicRng::new(0x2222_3333_4444_5555);
            let mut machine = PairVerifyMachine::new("192.0.2.55:7000", cred);
            machine.start(&mut rng).expect("start");
            let _ = machine.poll_tx().expect("V1");
            let v2_http = http_tlv_ok(&encode_tlv8(&bad_v2_items));
            assert!(
                matches!(
                    machine.handle_rx(&v2_http),
                    Err(CoreError::PairingFailed(_))
                ),
                "malformed V2 TLV {bad_v2_items:?} must be rejected"
            );
        }

        // 4. V4 rejects missing TLV_STATE, wrong TLV_STATE, 2-byte TLV_STATE, and empty TLV_ERROR.
        for bad_v4_items in [
            vec![],
            vec![TlvItem::byte(TLV_STATE, 2)],
            vec![TlvItem::new(TLV_STATE, vec![4, 0])],
            vec![TlvItem::byte(TLV_STATE, 4), TlvItem::new(TLV_ERROR, vec![])],
        ] {
            let (cred, atv_ed) = make_test_cred();
            let mut rng = DeterministicRng::new(0x7777_8888_9999_AAAA);
            let mut machine = PairVerifyMachine::new("192.0.2.55:7000", cred.clone());
            machine.start(&mut rng).expect("start");
            let v1_req = machine.poll_tx().expect("V1");
            let v1_tlv = decode_tlv8(&extract_http_body(&v1_req)).expect("v1 tlv");
            let mut cli_xpub = [0u8; 32];
            cli_xpub.copy_from_slice(v1_tlv.get(&TLV_PUBLIC_KEY).expect("v1 pub"));

            let srv_xsec = StaticSecret::from([0x66u8; 32]);
            let srv_xpub = PublicKey::from(&srv_xsec).to_bytes();
            let shared = srv_xsec
                .diffie_hellman(&PublicKey::from(cli_xpub))
                .to_bytes();
            let vkey = hkdf_sha512_32(
                &shared,
                b"Pair-Verify-Encrypt-Salt",
                b"Pair-Verify-Encrypt-Info",
            )
            .expect("vkey");
            let vaead = ChaCha20Poly1305::new(Key::from_slice(&vkey));
            let mut v2_msg = Vec::new();
            v2_msg.extend_from_slice(&srv_xpub);
            v2_msg.extend_from_slice(cred.device_id.as_bytes());
            v2_msg.extend_from_slice(&cli_xpub);
            let v2_sig = atv_ed.sign(&v2_msg);
            let v2_sub = encode_tlv8(&[
                TlvItem::new(TLV_IDENTIFIER, cred.device_id.as_bytes().to_vec()),
                TlvItem::new(TLV_SIGNATURE, v2_sig.to_bytes().to_vec()),
            ]);
            let v2_enc = vaead
                .encrypt(
                    Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                    Payload {
                        msg: &v2_sub,
                        aad: &[],
                    },
                )
                .expect("v2 enc");
            let v2_http = http_tlv_ok(&encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 2),
                TlvItem::new(TLV_PUBLIC_KEY, srv_xpub.to_vec()),
                TlvItem::new(TLV_ENCRYPTED_DATA, v2_enc),
            ]));
            assert!(machine.handle_rx(&v2_http).expect("v2 ok").is_none());

            let v4_http = http_tlv_ok(&encode_tlv8(&bad_v4_items));
            assert!(
                matches!(
                    machine.handle_rx(&v4_http),
                    Err(CoreError::PairingFailed(_))
                ),
                "malformed V4 TLV {bad_v4_items:?} must be rejected"
            );
        }
    }
}
