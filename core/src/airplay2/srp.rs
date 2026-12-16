// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! RFC 5054 3072-bit SRP-6a HomeKit HAP `Pair-Setup` (`M1`–`M6` persistent and `3939` transient)
//! state machine and JSON credential vault persistence.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::airplay2::hap::{derive_hap_control_keys, hkdf_sha512_32};
use crate::airplay2::http::{parse_http_headers_and_content_length, HttpByteDecoder, HttpMessage};
use crate::airplay2::tlv8::{
    decode_tlv8, describe_tlv_error, encode_tlv8, screen_capture_acl_opack, TlvItem,
    METHOD_PAIR_SETUP, PAIRING_FLAG_TRANSIENT, TLV_ACL, TLV_ENCRYPTED_DATA, TLV_ERROR,
    TLV_ERR_AUTHENTICATION, TLV_ERR_BACKOFF, TLV_ERR_BUSY, TLV_ERR_MAX_PEERS, TLV_ERR_MAX_TRIES,
    TLV_ERR_UNAVAILABLE, TLV_FLAGS, TLV_IDENTIFIER, TLV_METHOD, TLV_PROOF, TLV_PUBLIC_KEY,
    TLV_RETRY_DELAY, TLV_SALT, TLV_SIGNATURE, TLV_STATE,
};
use crate::error::CoreError;
use crate::hex::{decode_hex_exact, encode_hex};
use crate::sans_io::{OsRng, RngSource, TimestampNs};

/// RFC 5054 3072-bit SRP-6a safe prime modulus N (384 bytes big-endian).
pub const RFC5054_3072_PRIME_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
);

const fn parse_const_hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

const fn build_rfc5054_3072_prime_bytes() -> [u8; 384] {
    let hex = RFC5054_3072_PRIME_HEX.as_bytes();
    let mut out = [0u8; 384];
    let mut i = 0usize;
    while i < 384 {
        let hi = parse_const_hex_nibble(hex[i * 2]);
        let lo = parse_const_hex_nibble(hex[i * 2 + 1]);
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    out
}

/// Pre-decoded 384-byte big-endian RFC 5054 3072-bit safe prime modulus `N`.
pub const RFC5054_3072_PRIME_BYTES: [u8; 384] = build_rfc5054_3072_prime_bytes();

/// RFC 5054 3072-bit SRP-6a generator `g = 5`.
pub const SRP_GENERATOR: u32 = 5;
/// HomeKit HAP Pair-Setup SRP username.
pub const SRP_USERNAME: &str = "Pair-Setup";
/// Standard AirPlay 2 transient pairing PIN (`TLVFlags = 0x00000010`).
pub const TRANSIENT_PAIRING_PIN: &str = "3939";

/// Returns the RFC 5054 3072-bit prime `N` as a `BigUint`.
pub fn srp_modulus_n() -> BigUint {
    BigUint::from_bytes_be(&RFC5054_3072_PRIME_BYTES)
}

/// Returns the RFC 5054 3072-bit generator `g = 5` as a `BigUint`.
pub fn srp_generator_g() -> BigUint {
    BigUint::from(SRP_GENERATOR)
}

/// Pads a big-endian byte slice with leading zero bytes to exactly 384 bytes.
pub fn pad384(bytes: &[u8]) -> [u8; 384] {
    let mut out = [0u8; 384];
    if bytes.len() >= 384 {
        out.copy_from_slice(&bytes[bytes.len() - 384..]);
    } else {
        out[384 - bytes.len()..].copy_from_slice(bytes);
    }
    out
}

/// Serializes a `BigUint` into a 384-byte big-endian array.
pub fn biguint_to_pad384(n: &BigUint) -> [u8; 384] {
    pad384(&n.to_bytes_be())
}

/// Computes SRP-6a multiplier `k = SHA512(pad384(N) || pad384(g))`.
pub fn srp_multiplier_k() -> BigUint {
    let n_bytes = biguint_to_pad384(&srp_modulus_n());
    let g_bytes = biguint_to_pad384(&srp_generator_g());
    let mut hasher = Sha512::new();
    hasher.update(n_bytes);
    hasher.update(g_bytes);
    BigUint::from_bytes_be(&hasher.finalize())
}

/// RFC 5054 3072-bit SRP-6a client implementing HomeKit HAP Pair-Setup math.
pub struct SrpClient {
    username: String,
    password: String,
    n: BigUint,
    g: BigUint,
    a: BigUint,
    pub_a: BigUint,
    session_key: Option<[u8; 64]>,
    expected_m2: Option<[u8; 64]>,
}

impl SrpClient {
    /// Initializes a new SRP-6a client with a fresh 256-bit cryptographic random ephemeral `a`.
    pub fn new(pin: &str) -> Result<Self, CoreError> {
        Self::with_rng(pin, &mut OsRng)
    }

    /// Initializes a new SRP-6a client using an injected [`RngSource`].
    pub fn with_rng(pin: &str, rng: &mut dyn RngSource) -> Result<Self, CoreError> {
        let mut priv_bytes = [0u8; 32];
        rng.fill_bytes(&mut priv_bytes)?;
        Self::with_private_key(pin, &priv_bytes)
    }

    /// Initializes an SRP-6a client with explicit ephemeral private bytes (useful for deterministic tests).
    pub fn with_private_key(pin: &str, priv_a_bytes: &[u8]) -> Result<Self, CoreError> {
        let n = srp_modulus_n();
        let g = srp_generator_g();
        let mut a = BigUint::from_bytes_be(priv_a_bytes) % &n;
        if a == BigUint::from(0u8) {
            a = BigUint::from(1u8);
        }
        let pub_a = g.modpow(&a, &n);
        Ok(Self {
            username: SRP_USERNAME.to_string(),
            password: pin.to_string(),
            n,
            g,
            a,
            pub_a,
            session_key: None,
            expected_m2: None,
        })
    }

    /// Returns the 384-byte client ephemeral public key `A = g^a mod N`.
    pub fn public_key_a(&self) -> [u8; 384] {
        biguint_to_pad384(&self.pub_a)
    }

    /// Processes server `salt` (16 bytes) and server public key `B` (384 bytes), returning
    /// the 64-byte client proof `M1` using the Apple HomeKit unpadded-`g` hash convention.
    pub fn step(&mut self, salt: &[u8], server_b_bytes: &[u8]) -> Result<[u8; 64], CoreError> {
        let server_b = BigUint::from_bytes_be(server_b_bytes);
        let b_mod_n = &server_b % &self.n;
        if b_mod_n == BigUint::from(0u8) {
            return Err(CoreError::PairingFailed(
                "invalid SRP server public key: B mod N == 0".to_string(),
            ));
        }

        let pad_a = biguint_to_pad384(&self.pub_a);
        let pad_b = biguint_to_pad384(&server_b);

        // u = SHA512(pad384(A) || pad384(B))
        let mut h_u = Sha512::new();
        h_u.update(pad_a);
        h_u.update(pad_b);
        let u = BigUint::from_bytes_be(&h_u.finalize());
        if u == BigUint::from(0u8) {
            return Err(CoreError::PairingFailed(
                "invalid SRP scrambler: u == 0".to_string(),
            ));
        }

        // x = SHA512(s || SHA512("Pair-Setup:" || PIN))
        let mut h_ip = Sha512::new();
        h_ip.update(self.username.as_bytes());
        h_ip.update(b":");
        h_ip.update(self.password.as_bytes());
        let ip_digest = h_ip.finalize();

        let mut h_x = Sha512::new();
        h_x.update(salt);
        h_x.update(ip_digest);
        let x = BigUint::from_bytes_be(&h_x.finalize());

        // v = g^x mod N
        let v = self.g.modpow(&x, &self.n);

        // k = H(pad384(N) || pad384(g))
        let k = srp_multiplier_k();

        // base = (B - k*v) mod N using unsigned BigUint arithmetic
        let kv = (&k * &v) % &self.n;
        let base = if b_mod_n >= kv {
            &b_mod_n - &kv
        } else {
            &b_mod_n + &self.n - &kv
        };
        if base == BigUint::from(0u8) {
            return Err(CoreError::PairingFailed(
                "invalid SRP base: (B - k*v) mod N == 0".to_string(),
            ));
        }

        // exp = a + u * x
        let exp = &self.a + (&u * &x);

        // S = base^exp mod N
        let shared_s = base.modpow(&exp, &self.n);
        let pad_s = biguint_to_pad384(&shared_s);

        // K = SHA512(pad384(S))
        let k_digest = Sha512::digest(pad_s);
        let mut session_k = [0u8; 64];
        session_k.copy_from_slice(&k_digest);

        // Apple HomeKit M1 quirk: H(N) hashes pad384(N), while H(g) hashes unpadded 1-byte g (0x05)
        let h_n = Sha512::digest(biguint_to_pad384(&self.n));
        let h_g = Sha512::digest(self.g.to_bytes_be());
        let mut h_xor = [0u8; 64];
        for i in 0..64 {
            h_xor[i] = h_n[i] ^ h_g[i];
        }
        let h_i = Sha512::digest(self.username.as_bytes());

        let mut h_m1 = Sha512::new();
        h_m1.update(h_xor);
        h_m1.update(h_i);
        h_m1.update(salt);
        h_m1.update(pad_a);
        h_m1.update(pad_b);
        h_m1.update(session_k);
        let m1_digest = h_m1.finalize();
        let mut m1 = [0u8; 64];
        m1.copy_from_slice(&m1_digest);

        // M2 = SHA512(pad384(A) || M1 || K)
        let mut h_m2 = Sha512::new();
        h_m2.update(pad_a);
        h_m2.update(m1);
        h_m2.update(session_k);
        let m2_digest = h_m2.finalize();
        let mut m2 = [0u8; 64];
        m2.copy_from_slice(&m2_digest);

        self.session_key = Some(session_k);
        self.expected_m2 = Some(m2);
        Ok(m1)
    }

    /// Constant-time verification of the receiver's `M2` server proof.
    pub fn verify_server_proof(&self, server_m2: &[u8]) -> bool {
        let Some(expected) = &self.expected_m2 else {
            return false;
        };
        if server_m2.len() != expected.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(server_m2.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Returns the 64-byte SRP session key `K` after [`SrpClient::step`].
    pub fn session_key(&self) -> Option<&[u8; 64]> {
        self.session_key.as_ref()
    }
}

/// Persisted long-term Ed25519 pairing credentials for an AirPlay 2 receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCredential {
    pub device_id: String,
    pub device_name: String,
    pub client_uuid: String,
    /// 32-byte Ed25519 signing key seed (64 lowercase hex chars).
    pub client_ltsk_hex: String,
    /// 32-byte Ed25519 client public key (64 lowercase hex chars).
    pub client_ltpk_hex: String,
    /// 32-byte Ed25519 receiver long-term public key (64 lowercase hex chars).
    pub device_ltpk_hex: String,
    pub paired_at_unix: u64,
}

/// JSON credential vault persisting paired receiver credentials (`0600` on Unix).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CredentialVault {
    pub devices: BTreeMap<String, DeviceCredential>,
}

impl CredentialVault {
    /// Returns the default ThrowBeam credential vault path (`~/.config/throwbeam/credentials.json`).
    pub fn default_path() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg)
                    .join("throwbeam")
                    .join("credentials.json");
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home)
                    .join(".config")
                    .join("throwbeam")
                    .join("credentials.json");
            }
        }
        PathBuf::from(".throwbeam-credentials.json")
    }

    /// Loads an existing credential vault from disk, or returns an empty vault if the file does not exist.
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path).map_err(|e| {
            CoreError::InvalidArgument(format!(
                "failed to read credential vault '{}': {e}",
                path.display()
            ))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            CoreError::ProtocolParse(format!(
                "invalid credential vault JSON '{}': {e}",
                path.display()
            ))
        })
    }

    /// Atomically saves the credential vault to disk with owner-only (`0600`) permissions on Unix.
    pub fn save(&self, path: &Path) -> Result<(), CoreError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| CoreError::ProtocolParse(format!("failed to serialize vault: {e}")))?;

        let file_name = path.file_name().ok_or_else(|| {
            CoreError::InvalidArgument(format!(
                "credential vault path '{}' has no file name",
                path.display()
            ))
        })?;
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut tmp_name = file_name.to_os_string();
        tmp_name.push(format!(".{}.{}.tmp", std::process::id(), seq));
        let tmp_path = path.with_file_name(tmp_name);

        {
            let mut opts = fs::OpenOptions::new();
            opts.create(true).truncate(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;

        Ok(())
    }

    /// Retrieves a stored credential by device ID (case-insensitive MAC or endpoint key).
    pub fn get(&self, device_id: &str) -> Option<&DeviceCredential> {
        self.devices
            .get(device_id)
            .or_else(|| self.devices.get(&device_id.to_ascii_uppercase()))
            .or_else(|| self.devices.get(&device_id.to_ascii_lowercase()))
    }

    /// Inserts or updates a credential under both its canonical `device_id` and an optional alias key.
    pub fn put(&mut self, cred: DeviceCredential, alias_key: Option<&str>) {
        let key = cred.device_id.clone();
        if let Some(alias) = alias_key {
            if !alias.is_empty() && alias != key {
                self.devices.insert(alias.to_string(), cred.clone());
            }
        }
        self.devices.insert(key, cred);
    }
}

/// Pair-Setup authentication mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairSetupMode {
    /// Triggers `POST /pair-pin-start` so the TV displays a 4-digit PIN, keeps the TCP socket open
    /// while the caller supplies the PIN, and executes full `M1`–`M6` with `Tag 0x12` ScreenCapture ACL.
    InteractiveOnScreenPin,
    /// Runs `M1`–`M6` directly using an explicit 4-digit PIN (skips `/pair-pin-start`).
    ExplicitPin(String),
    /// HomeKit transient pairing (`TLVFlags = 0x00000010`, `PIN = "3939"`, `M1`–`M4` only),
    /// upgrading the same TCP socket directly to HAP ChaCha20-Poly1305 without persistent credentials.
    TransientPin3939,
}

/// Outcome of a HomeKit HAP Pair-Setup exchange.
#[deprecated(
    since = "0.1.0",
    note = "Use sans-I/O AirPlay2Session (with TokioAirPlay2Client) or PairSetupMachine instead"
)]
pub enum PairSetupOutcome {
    /// Full `M1`–`M6` pairing succeeded; save [`DeviceCredential`] and run `Pair-Verify` for sessions.
    Paired(DeviceCredential),
    /// Transient `PIN = "3939"` `M1`–`M4` succeeded; the open TCP socket is immediately ready to
    /// upgrade to [`crate::airplay2::hap::HapStream`] with `write_key` and `read_key`.
    TransientSession {
        shared_secret: Vec<u8>,
        write_key: [u8; 32],
        read_key: [u8; 32],
        stream: TcpStream,
    },
}

/// HomeKit HAP Pair-Setup client supporting transient (`"3939"`) and full `M1`–`M6` PIN pairing.
#[deprecated(
    since = "0.1.0",
    note = "Use sans-I/O AirPlay2Session (with TokioAirPlay2Client) or PairSetupMachine instead"
)]
pub struct PairSetupClient {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
    /// Includes the mandatory 26-byte OPACK `ScreenCapture` ACL token (`Tag 0x12`) in M5.
    pub include_screen_capture_acl: bool,
}

#[allow(deprecated)]
impl PairSetupClient {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            timeout: Duration::from_secs(10),
            include_screen_capture_acl: true,
        }
    }

    /// Executes transient HomeKit HAP Pair-Setup (`PIN = "3939"`, `TLVFlags = 0x00000010`, `M1`–`M4`).
    ///
    /// On success, returns [`PairSetupOutcome::TransientSession`] holding the live TCP socket ready
    /// to be upgraded to [`crate::airplay2::hap::HapStream`].
    pub fn pair_transient(&self) -> Result<PairSetupOutcome, CoreError> {
        let addr = format!("{}:{}", self.host, self.port);
        let mut stream = TcpStream::connect(&addr)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let _ = stream.set_nodelay(true);

        let shared_secret =
            self.run_transient_over_stream(&mut stream, &format!("{}:{}", self.host, self.port))?;
        let (write_key, read_key) = derive_hap_control_keys(&shared_secret)?;

        Ok(PairSetupOutcome::TransientSession {
            shared_secret,
            write_key,
            read_key,
            stream,
        })
    }

    /// Executes transient `M1`–`M4` SRP-6a (`PIN = "3939"`, `TLVFlags = 0x10`) over any `Read + Write` stream.
    pub fn run_transient_over_stream<S: Read + Write>(
        &self,
        stream: &mut S,
        host_header: &str,
    ) -> Result<Vec<u8>, CoreError> {
        let mut srp = SrpClient::new(TRANSIENT_PAIRING_PIN)?;

        let m1_body = encode_tlv8(&[
            TlvItem::byte(TLV_METHOD, METHOD_PAIR_SETUP),
            TlvItem::byte(TLV_STATE, 1),
            TlvItem::new(TLV_FLAGS, PAIRING_FLAG_TRANSIENT.to_le_bytes()),
        ]);
        let m2_tlv = post_tlv_over_stream(stream, host_header, "/pair-setup", &m1_body)?;
        check_tlv_error("Pair-Setup M2 (transient)", &m2_tlv)?;

        let salt = m2_tlv.get(&TLV_SALT).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M2 missing salt (0x02)".to_string())
        })?;
        let server_b = m2_tlv.get(&TLV_PUBLIC_KEY).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M2 missing server public key B (0x03)".to_string())
        })?;

        let client_m1 = srp.step(salt, server_b)?;

        let m3_body = encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 3),
            TlvItem::new(TLV_PUBLIC_KEY, srp.public_key_a().to_vec()),
            TlvItem::new(TLV_PROOF, client_m1.to_vec()),
        ]);
        let m4_tlv = post_tlv_over_stream(stream, host_header, "/pair-setup", &m3_body)?;
        check_tlv_error("Pair-Setup M4 (transient)", &m4_tlv)?;

        let server_m2 = m4_tlv.get(&TLV_PROOF).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M4 missing server proof (0x04)".to_string())
        })?;
        if !srp.verify_server_proof(server_m2) {
            return Err(CoreError::PairingFailed(
                "transient Pair-Setup M4 server proof M2 mismatch".to_string(),
            ));
        }

        let session_k = srp.session_key().ok_or_else(|| {
            CoreError::PairingFailed("missing SRP session key after M4".to_string())
        })?;
        Ok(session_k.to_vec())
    }

    /// Executes full HomeKit HAP Pair-Setup (`M1`–`M6`) over a single persistent TCP socket.
    ///
    /// When `trigger_pin_start` is `true`, transmits `POST /pair-pin-start` first so the TV
    /// displays a 4-digit on-screen PIN, then invokes `pin_provider()` while holding that exact
    /// TCP connection open, and completes `M1`–`M6`.
    ///
    /// Note: On `tvOS 27.2` interactive `/pair-pin-start` sessions, `M5` must omit `Tag 0x12`
    /// (`TLV_ACL`) or the receiver replies with `TLVError 0x07`; non-pin-start Pair-Setup
    /// honors `self.include_screen_capture_acl`.
    pub fn pair_setup_full<F>(
        &self,
        trigger_pin_start: bool,
        pin_provider: F,
    ) -> Result<DeviceCredential, CoreError>
    where
        F: FnOnce() -> Result<String, CoreError>,
    {
        let addr = format!("{}:{}", self.host, self.port);
        let mut stream = TcpStream::connect(&addr)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let _ = stream.set_nodelay(true);
        let host_header = format!("{}:{}", self.host, self.port);

        if trigger_pin_start {
            post_empty_http_over_stream(&mut stream, &host_header, "/pair-pin-start")?;
        }

        let pin = pin_provider()?;
        let pin_trimmed = pin.trim();
        if pin_trimmed.is_empty() {
            return Err(CoreError::InvalidArgument(
                "pairing PIN cannot be empty".to_string(),
            ));
        }

        let include_acl = if trigger_pin_start {
            false
        } else {
            self.include_screen_capture_acl
        };
        self.run_full_m1_m6_over_stream_with_acl(
            &mut stream,
            &host_header,
            pin_trimmed,
            include_acl,
        )
    }

    /// Executes `M1`–`M6` over an open stream with the given PIN using `self.include_screen_capture_acl`.
    pub fn run_full_m1_m6_over_stream<S: Read + Write>(
        &self,
        stream: &mut S,
        host_header: &str,
        pin: &str,
    ) -> Result<DeviceCredential, CoreError> {
        self.run_full_m1_m6_over_stream_with_acl(
            stream,
            host_header,
            pin,
            self.include_screen_capture_acl,
        )
    }

    /// Executes `M1`–`M6` over an open stream with explicit control over `Tag 0x12` OPACK ACL inclusion.
    pub fn run_full_m1_m6_over_stream_with_acl<S: Read + Write>(
        &self,
        stream: &mut S,
        host_header: &str,
        pin: &str,
        include_acl: bool,
    ) -> Result<DeviceCredential, CoreError> {
        let mut srp = SrpClient::new(pin)?;

        // M1 -> M2 (with backoff retry on TLVError 0x03)
        let m1_body = encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 1),
            TlvItem::byte(TLV_METHOD, METHOD_PAIR_SETUP),
        ]);
        let mut m2_tlv = BTreeMap::new();
        for attempt in 0..3 {
            m2_tlv = post_tlv_over_stream(stream, host_header, "/pair-setup", &m1_body)?;
            if let Some(err_bytes) = m2_tlv.get(&TLV_ERROR) {
                if err_bytes.first().copied() == Some(TLV_ERR_BACKOFF) && attempt < 2 {
                    std::thread::sleep(Duration::from_millis(1500));
                    continue;
                }
            }
            check_tlv_error("Pair-Setup M2", &m2_tlv)?;
            break;
        }

        let salt = m2_tlv.get(&TLV_SALT).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M2 missing salt (0x02)".to_string())
        })?;
        let server_b = m2_tlv.get(&TLV_PUBLIC_KEY).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M2 missing server public key B (0x03)".to_string())
        })?;

        let client_m1 = srp.step(salt, server_b)?;

        // M3 -> M4
        let m3_body = encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 3),
            TlvItem::new(TLV_PUBLIC_KEY, srp.public_key_a().to_vec()),
            TlvItem::new(TLV_PROOF, client_m1.to_vec()),
        ]);
        let m4_tlv = post_tlv_over_stream(stream, host_header, "/pair-setup", &m3_body)?;
        check_tlv_error("Pair-Setup M4 (check 4-digit PIN)", &m4_tlv)?;

        let server_m2 = m4_tlv.get(&TLV_PROOF).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M4 missing server proof (0x04)".to_string())
        })?;
        if !srp.verify_server_proof(server_m2) {
            return Err(CoreError::PairingFailed(
                "Pair-Setup M4 server proof M2 mismatch".to_string(),
            ));
        }

        let session_k = srp.session_key().ok_or_else(|| {
            CoreError::PairingFailed("SRP session key unavailable after M4".to_string())
        })?;

        // Derive M5/M6 keys from 64-byte SRP K via HKDF-SHA-512
        let encrypt_key = hkdf_sha512_32(
            session_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )?;
        let controller_sign_key = hkdf_sha512_32(
            session_k,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        )?;
        let accessory_sign_key = hkdf_sha512_32(
            session_k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )?;

        // Generate fresh long-term Ed25519 identity keypair + client UUID
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed)
            .map_err(|e| CoreError::Crypto(format!("CSPRNG failed for Ed25519 seed: {e}")))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let client_pub = signing_key.verifying_key().to_bytes();
        let client_uuid = generate_uuid_v4()?;

        let mut sig_data = Vec::with_capacity(32 + client_uuid.len() + 32);
        sig_data.extend_from_slice(&controller_sign_key);
        sig_data.extend_from_slice(client_uuid.as_bytes());
        sig_data.extend_from_slice(&client_pub);
        let client_sig = signing_key.sign(&sig_data);

        let mut m5_items = vec![
            TlvItem::new(TLV_IDENTIFIER, client_uuid.as_bytes().to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, client_pub.to_vec()),
            TlvItem::new(TLV_SIGNATURE, client_sig.to_bytes().to_vec()),
        ];
        if include_acl {
            m5_items.push(TlvItem::new(TLV_ACL, screen_capture_acl_opack()));
        }
        let m5_sub_tlv = encode_tlv8(&m5_items);

        let aead = ChaCha20Poly1305::new(Key::from_slice(&encrypt_key));
        let m5_nonce = *b"\x00\x00\x00\x00PS-Msg05";
        let m5_encrypted = aead
            .encrypt(
                Nonce::from_slice(&m5_nonce),
                Payload {
                    msg: &m5_sub_tlv,
                    aad: &[],
                },
            )
            .map_err(|_| CoreError::Crypto("Pair-Setup M5 AEAD encryption failed".to_string()))?;

        let m5_body = encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 5),
            TlvItem::new(TLV_ENCRYPTED_DATA, m5_encrypted),
        ]);
        let m6_tlv = post_tlv_over_stream(stream, host_header, "/pair-setup", &m5_body)?;
        check_tlv_error("Pair-Setup M6 (ACL or signature rejected)", &m6_tlv)?;

        let m6_enc = m6_tlv.get(&TLV_ENCRYPTED_DATA).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M6 missing encrypted payload (0x05)".to_string())
        })?;
        let m6_nonce = *b"\x00\x00\x00\x00PS-Msg06";
        let m6_plain = aead
            .decrypt(
                Nonce::from_slice(&m6_nonce),
                Payload {
                    msg: m6_enc,
                    aad: &[],
                },
            )
            .map_err(|_| {
                CoreError::PairingFailed("Pair-Setup M6 AEAD decryption failed".to_string())
            })?;

        let m6_sub = decode_tlv8(&m6_plain)?;
        let accessory_id_bytes = m6_sub.get(&TLV_IDENTIFIER).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M6 sub-TLV missing identifier (0x01)".to_string())
        })?;
        let accessory_pub_bytes = m6_sub.get(&TLV_PUBLIC_KEY).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M6 sub-TLV missing public key (0x03)".to_string())
        })?;
        let accessory_sig_bytes = m6_sub.get(&TLV_SIGNATURE).ok_or_else(|| {
            CoreError::PairingFailed("Pair-Setup M6 sub-TLV missing signature (0x0A)".to_string())
        })?;

        if accessory_pub_bytes.len() != 32 || accessory_sig_bytes.len() != 64 {
            return Err(CoreError::PairingFailed(format!(
                "Pair-Setup M6 invalid accessory key/sig lengths ({}/{})",
                accessory_pub_bytes.len(),
                accessory_sig_bytes.len()
            )));
        }

        let mut acc_pub_arr = [0u8; 32];
        acc_pub_arr.copy_from_slice(accessory_pub_bytes);
        let mut acc_sig_arr = [0u8; 64];
        acc_sig_arr.copy_from_slice(accessory_sig_bytes);

        let verifying_key = VerifyingKey::from_bytes(&acc_pub_arr).map_err(|e| {
            CoreError::PairingFailed(format!("invalid M6 accessory Ed25519 key: {e}"))
        })?;
        let signature = Signature::from_bytes(&acc_sig_arr);

        let mut expected_sig_data =
            Vec::with_capacity(32 + accessory_id_bytes.len() + accessory_pub_bytes.len());
        expected_sig_data.extend_from_slice(&accessory_sign_key);
        expected_sig_data.extend_from_slice(accessory_id_bytes);
        expected_sig_data.extend_from_slice(accessory_pub_bytes);

        verifying_key
            .verify_strict(&expected_sig_data, &signature)
            .map_err(|e| {
                CoreError::PairingFailed(format!(
                    "Pair-Setup M6 accessory Ed25519 signature verification failed: {e}"
                ))
            })?;

        let accessory_id = String::from_utf8_lossy(accessory_id_bytes)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Ok(DeviceCredential {
            device_id: accessory_id.clone(),
            device_name: accessory_id,
            client_uuid,
            client_ltsk_hex: encode_hex(&seed),
            client_ltpk_hex: encode_hex(&client_pub),
            device_ltpk_hex: encode_hex(&acc_pub_arr),
            paired_at_unix: now_unix,
        })
    }
}

/// Checks a decoded TLV8 map for `TLV_ERROR` (`0x07`) and returns an actionable error if present.
pub fn check_tlv_error(stage: &str, tlv: &BTreeMap<u8, Vec<u8>>) -> Result<(), CoreError> {
    if let Some(err_bytes) = tlv.get(&TLV_ERROR) {
        if let Some(&code) = err_bytes.first() {
            let hint = match code {
                TLV_ERR_AUTHENTICATION => {
                    if stage.contains("Pair-Verify") {
                        " (stored pairing credentials were rejected by receiver; re-pair with an on-screen PIN)"
                    } else if stage.contains("transient") {
                        " (receiver requires an on-screen PIN instead of transient PIN 3939)"
                    } else {
                        " (verify the 4-digit PIN displayed on the receiver)"
                    }
                }
                TLV_ERR_BACKOFF => {
                    " (receiver requested pairing cooldown; wait a moment and retry)"
                }
                TLV_ERR_MAX_PEERS => {
                    " (receiver pairing table is full; clear paired devices in TV AirPlay settings)"
                }
                TLV_ERR_MAX_TRIES => {
                    " (too many incorrect PIN attempts; restart pairing on the receiver)"
                }
                TLV_ERR_UNAVAILABLE => {
                    " (pairing mode unavailable on receiver; check TV AirPlay access settings)"
                }
                TLV_ERR_BUSY => {
                    " (receiver is busy with another pairing or AirPlay session; retry shortly)"
                }
                _ => "",
            };
            return Err(CoreError::PairingFailed(format!(
                "{stage} rejected with TLV error {}: 0x{code:02x}{hint}",
                describe_tlv_error(code)
            )));
        }
    }
    Ok(())
}

/// Parses optional HAP `TLV_RETRY_DELAY` (`0x08`, 1- or 2-byte LE seconds) into nanoseconds,
/// falling back to [`PAIR_SETUP_BACKOFF_NS`] (`1.5 s`) when absent or zero, and clamping to
/// `[500 ms, 10 s]` so a quirky TV cannot stall pairing indefinitely.
fn parse_tlv_retry_delay_ns(tlv: &BTreeMap<u8, Vec<u8>>) -> TimestampNs {
    let secs = match tlv.get(&TLV_RETRY_DELAY).map(Vec::as_slice) {
        Some([b0]) => u64::from(*b0),
        Some([b0, b1, ..]) => u64::from(u16::from_le_bytes([*b0, *b1])),
        _ => return PAIR_SETUP_BACKOFF_NS,
    };
    if secs == 0 {
        return PAIR_SETUP_BACKOFF_NS;
    }
    secs.saturating_mul(1_000_000_000)
        .clamp(500_000_000, 10_000_000_000)
}

/// Returns `true` when `err` indicates that transient PIN 3939 pairing was rejected because the
/// receiver requires interactive PIN pairing or stricter AirPlay access control.
pub fn is_transient_pairing_rejected_error(err: &CoreError) -> bool {
    let CoreError::PairingFailed(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("transient")
        || lower.contains("0x02")
        || lower.contains("0x06")
        || lower.contains("status 403")
        || lower.contains("status 470")
}

/// Returns `true` when `err` indicates stored Pair-Verify credentials were rejected by the
/// receiver and the user should re-pair.
pub fn is_credential_rejected_error(err: &CoreError) -> bool {
    let CoreError::PairingFailed(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("pair-verify")
        && (lower.contains("0x02")
            || lower.contains("authentication")
            || lower.contains("signature")
            || lower.contains("status 403")
            || lower.contains("status 470"))
}

/// Generates an RFC 4122 version-4 UUID string using `OsRng`.
pub fn generate_uuid_v4() -> Result<String, CoreError> {
    generate_uuid_v4_with_rng(&mut OsRng)
}

/// Generates an RFC 4122 version-4 UUID string using an injected [`RngSource`].
pub fn generate_uuid_v4_with_rng(rng: &mut dyn RngSource) -> Result<String, CoreError> {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

/// Sends an empty HTTP/1.1 POST request (such as `/pair-pin-start`) over a persistent stream
/// without over-reading past the HTTP response body.
pub fn post_empty_http_over_stream<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    uri: &str,
) -> Result<(u16, Vec<u8>), CoreError> {
    let req = format!(
        "POST {uri} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: AirPlay/320.20\r\n\
         X-Apple-HKP: 3\r\n\
         Connection: keep-alive\r\n\
         Content-Length: 0\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let (status, _headers, body) = read_http_response_exact(stream)?;
    if status != 200 {
        return Err(CoreError::PairingFailed(format!(
            "POST {uri} returned HTTP status {status}"
        )));
    }
    Ok((status, body))
}

/// Sends an HTTP/1.1 `POST` carrying `application/pairing+tlv8` over a persistent stream
/// without over-reading past `Content-Length`, and decodes the TLV8 reply.
pub fn post_tlv_over_stream<S: Read + Write>(
    stream: &mut S,
    host_header: &str,
    uri: &str,
    tlv_body: &[u8],
) -> Result<BTreeMap<u8, Vec<u8>>, CoreError> {
    let hdr = format!(
        "POST {uri} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: AirPlay/320.20\r\n\
         X-Apple-HKP: 3\r\n\
         Connection: keep-alive\r\n\
         Content-Type: application/pairing+tlv8\r\n\
         Content-Length: {}\r\n\r\n",
        tlv_body.len()
    );
    stream.write_all(hdr.as_bytes())?;
    if !tlv_body.is_empty() {
        stream.write_all(tlv_body)?;
    }
    stream.flush()?;

    let (status, _headers, resp_body) = read_http_response_exact(stream)?;
    if status != 200 {
        return Err(CoreError::PairingFailed(format!(
            "POST {uri} returned HTTP status {status}"
        )));
    }
    decode_tlv8(&resp_body)
}

/// Parsed HTTP/RTSP status code, lowercased header map, and body bytes.
pub type RawHttpResponse = (u16, BTreeMap<String, String>, Vec<u8>);

/// Reads an HTTP/1.1 or RTSP/1.0 response reading headers byte-by-byte until `\r\n\r\n`
/// and then reading exact `Content-Length` bytes so the underlying socket stays aligned
/// to the very next byte (critical for in-place upgrade to HAP ChaCha20-Poly1305 framing).
pub fn read_http_response_exact<S: Read>(stream: &mut S) -> Result<RawHttpResponse, CoreError> {
    let mut header_bytes = Vec::with_capacity(512);
    let mut one = [0u8; 1];

    loop {
        let n = stream.read(&mut one)?;
        if n == 0 {
            return Err(CoreError::Network(
                "unexpected EOF while reading HTTP/RTSP response headers".to_string(),
            ));
        }
        header_bytes.push(one[0]);
        if header_bytes.len() >= 4 && &header_bytes[header_bytes.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if header_bytes.len() > 64 * 1024 {
            return Err(CoreError::ProtocolParse(
                "HTTP/RTSP response headers exceeded 64 KB limit".to_string(),
            ));
        }
    }

    let header_str = String::from_utf8_lossy(&header_bytes[..header_bytes.len() - 4]);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next().unwrap_or("");
    let status_code = parts
        .next()
        .ok_or_else(|| CoreError::ProtocolParse(format!("malformed status line '{status_line}'")))?
        .parse::<u16>()
        .map_err(|e| CoreError::ProtocolParse(format!("invalid status code: {e}")))?;

    let (headers, content_length) = parse_http_headers_and_content_length(lines)?;

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        stream.read_exact(&mut body)?;
    }

    Ok((status_code, headers, body))
}

/// Decodes a 32-byte Ed25519 seed (or 64-byte Go-style seed||pub key) from hex into a `SigningKey`.
pub fn signing_key_from_hex(hex_str: &str) -> Result<SigningKey, CoreError> {
    if let Ok(seed32) = decode_hex_exact::<32>(hex_str) {
        return Ok(SigningKey::from_bytes(&seed32));
    }
    if let Ok(key64) = decode_hex_exact::<64>(hex_str) {
        let mut seed32 = [0u8; 32];
        seed32.copy_from_slice(&key64[..32]);
        return Ok(SigningKey::from_bytes(&seed32));
    }
    Err(CoreError::PairingFailed(
        "invalid client Ed25519 private key hex (expected 32-byte seed or 64-byte key)".to_string(),
    ))
}

/// Deterministic backoff retry delay (`1500 ms` in nanoseconds) on `TLV_ERR_BACKOFF (0x03)`.
pub const PAIR_SETUP_BACKOFF_NS: TimestampNs = 1_500_000_000;

/// State of the `sans-I/O` [`PairSetupMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairSetupMachineState {
    Init,
    WaitingPinStartHttp,
    WaitingPinInput,
    WaitingM2 {
        attempt: u8,
    },
    BackoffUntil {
        deadline_ns: TimestampNs,
        attempt: u8,
    },
    WaitingM4,
    WaitingM6,
    Completed,
    Failed(String),
}

/// Terminal outcome emitted by [`PairSetupMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairSetupMachineOutcome {
    /// Full `M1`–`M6` pairing completed with long-term Ed25519 credentials.
    Paired(DeviceCredential),
    /// Transient `PIN = "3939"` `M1`–`M4` completed; `trailing_rx_bytes` preserves any
    /// post-HTTP HAP bytes already buffered on the socket boundary.
    Transient {
        shared_secret: Vec<u8>,
        write_key: [u8; 32],
        read_key: [u8; 32],
        trailing_rx_bytes: Vec<u8>,
    },
}

/// Events emitted by [`PairSetupMachine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairSetupEvent {
    PinRequired,
    Completed(PairSetupMachineOutcome),
}

struct PendingM5Identity {
    seed: [u8; 32],
    client_pub: [u8; 32],
    client_uuid: String,
}

/// Pure `sans-I/O` HomeKit HAP `Pair-Setup` (`M1`–`M6` & transient `3939`) state machine.
///
/// Handles `/pair-pin-start`, SRP-6a `M1`–`M4`, `1500 ms` `TLV_ERR_BACKOFF (0x03)` retries via
/// `poll_timeout` / `handle_timeout`, and Ed25519 `M5`–`M6` exchange without sockets or sleeps.
pub struct PairSetupMachine {
    host_header: String,
    mode: PairSetupMode,
    include_screen_capture_acl: bool,
    paired_at_unix: u64,
    state: PairSetupMachineState,
    srp: Option<SrpClient>,
    m1_body: Vec<u8>,
    pending_identity: Option<PendingM5Identity>,
    http_decoder: HttpByteDecoder,
    tx_queue: VecDeque<Vec<u8>>,
    events: VecDeque<PairSetupEvent>,
}

impl PairSetupMachine {
    pub fn new(
        host_header: impl Into<String>,
        mode: PairSetupMode,
        include_screen_capture_acl: bool,
        paired_at_unix: u64,
    ) -> Self {
        Self {
            host_header: host_header.into(),
            mode,
            include_screen_capture_acl,
            paired_at_unix,
            state: PairSetupMachineState::Init,
            srp: None,
            m1_body: Vec::new(),
            pending_identity: None,
            http_decoder: HttpByteDecoder::new(),
            tx_queue: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    pub fn state(&self) -> &PairSetupMachineState {
        &self.state
    }

    /// Starts the Pair-Setup handshake by emitting the initial HTTP request.
    pub fn start(
        &mut self,
        _now_ns: TimestampNs,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        if !matches!(self.state, PairSetupMachineState::Init) {
            return Err(CoreError::Unsupported(
                "PairSetupMachine::start called in non-Init state".to_string(),
            ));
        }

        match &self.mode {
            PairSetupMode::InteractiveOnScreenPin => {
                self.tx_queue
                    .push_back(build_http_empty_post(&self.host_header, "/pair-pin-start"));
                self.state = PairSetupMachineState::WaitingPinStartHttp;
            }
            PairSetupMode::ExplicitPin(pin) => {
                let pin_trimmed = pin.trim().to_string();
                if pin_trimmed.is_empty() {
                    return Err(CoreError::InvalidArgument(
                        "pairing PIN cannot be empty".to_string(),
                    ));
                }
                self.begin_m1(&pin_trimmed, false, rng)?;
            }
            PairSetupMode::TransientPin3939 => {
                self.begin_m1(TRANSIENT_PAIRING_PIN, true, rng)?;
            }
        }
        Ok(())
    }

    /// Supplies the interactive 4-digit PIN after [`PairSetupEvent::PinRequired`].
    pub fn supply_pin(
        &mut self,
        _now_ns: TimestampNs,
        pin: &str,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        if !matches!(self.state, PairSetupMachineState::WaitingPinInput) {
            return Err(CoreError::Unsupported(
                "PairSetupMachine::supply_pin called when not waiting for PIN input".to_string(),
            ));
        }
        let pin_trimmed = pin.trim();
        if pin_trimmed.is_empty() {
            return Err(CoreError::InvalidArgument(
                "pairing PIN cannot be empty".to_string(),
            ));
        }
        self.begin_m1(pin_trimmed, false, rng)
    }

    fn begin_m1(
        &mut self,
        pin: &str,
        transient: bool,
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        let srp = SrpClient::with_rng(pin, rng)?;
        let m1_body = if transient {
            encode_tlv8(&[
                TlvItem::byte(TLV_METHOD, METHOD_PAIR_SETUP),
                TlvItem::byte(TLV_STATE, 1),
                TlvItem::new(TLV_FLAGS, PAIRING_FLAG_TRANSIENT.to_le_bytes()),
            ])
        } else {
            encode_tlv8(&[
                TlvItem::byte(TLV_STATE, 1),
                TlvItem::byte(TLV_METHOD, METHOD_PAIR_SETUP),
            ])
        };
        let req = build_http_post_tlv(&self.host_header, "/pair-setup", &m1_body);
        self.srp = Some(srp);
        self.m1_body = m1_body;
        self.tx_queue.push_back(req);
        self.state = PairSetupMachineState::WaitingM2 { attempt: 0 };
        Ok(())
    }

    /// Feeds inbound TCP bytes from the receiver into the state machine.
    pub fn handle_rx(
        &mut self,
        now_ns: TimestampNs,
        data: &[u8],
        rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        self.http_decoder.feed(data);

        loop {
            let msg = match self.http_decoder.next_message() {
                Ok(Some(msg)) => msg,
                Ok(None) => break,
                Err(e) => {
                    if self.is_awaiting_rx() {
                        self.state = PairSetupMachineState::Failed(e.to_string());
                    }
                    return Err(e);
                }
            };

            match self.handle_rx_message(now_ns, msg, rng) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(e) => {
                    if self.is_awaiting_rx() {
                        self.state = PairSetupMachineState::Failed(e.to_string());
                    }
                    return Err(e);
                }
            }
        }

        Ok(())
    }

    fn is_awaiting_rx(&self) -> bool {
        matches!(
            self.state,
            PairSetupMachineState::WaitingPinStartHttp
                | PairSetupMachineState::WaitingM2 { .. }
                | PairSetupMachineState::WaitingM4
                | PairSetupMachineState::WaitingM6
        )
    }

    fn handle_rx_message(
        &mut self,
        now_ns: TimestampNs,
        msg: HttpMessage,
        rng: &mut dyn RngSource,
    ) -> Result<bool, CoreError> {
        let status = msg.status_code.unwrap_or(0);
        match self.state.clone() {
            PairSetupMachineState::WaitingPinStartHttp => {
                if status != 200 {
                    let hint = match status {
                        401 | 403 | 470 => {
                            " (check receiver AirPlay pairing policy — 'Require Code' or 'Everyone')"
                        }
                        404 | 405 | 501 => {
                            " (receiver does not use /pair-pin-start; try transient PIN 3939 or explicit PIN)"
                        }
                        _ => "",
                    };
                    return Err(CoreError::PairingFailed(format!(
                        "POST /pair-pin-start returned HTTP status {status}{hint}"
                    )));
                }
                self.state = PairSetupMachineState::WaitingPinInput;
                self.events.push_back(PairSetupEvent::PinRequired);
                Ok(false)
            }
            PairSetupMachineState::WaitingM2 { attempt } => {
                let is_transient = matches!(self.mode, PairSetupMode::TransientPin3939);
                let stage = if is_transient {
                    "Pair-Setup M2 (transient)"
                } else {
                    "Pair-Setup M2"
                };
                if status != 200 {
                    let hint = match status {
                        401 | 403 | 470 if is_transient => {
                            " (receiver requires on-screen PIN pairing instead of transient PIN 3939)"
                        }
                        401 | 403 | 470 => " (receiver denied pairing; check AirPlay access settings)",
                        _ => "",
                    };
                    return Err(CoreError::PairingFailed(format!(
                        "POST /pair-setup M2 returned HTTP status {status}{hint}"
                    )));
                }
                let m2_tlv = decode_tlv8(&msg.body)?;
                if let Some(err_bytes) = m2_tlv.get(&TLV_ERROR) {
                    if err_bytes.first().copied() == Some(TLV_ERR_BACKOFF) && attempt < 2 {
                        let backoff_ns = parse_tlv_retry_delay_ns(&m2_tlv);
                        self.state = PairSetupMachineState::BackoffUntil {
                            deadline_ns: now_ns.saturating_add(backoff_ns),
                            attempt: attempt + 1,
                        };
                        return Ok(true);
                    }
                }
                check_tlv_error(stage, &m2_tlv)?;

                let salt = m2_tlv.get(&TLV_SALT).ok_or_else(|| {
                    CoreError::PairingFailed("Pair-Setup M2 missing salt (0x02)".to_string())
                })?;
                let server_b = m2_tlv.get(&TLV_PUBLIC_KEY).ok_or_else(|| {
                    CoreError::PairingFailed(
                        "Pair-Setup M2 missing server public key B (0x03)".to_string(),
                    )
                })?;

                let srp = self.srp.as_mut().ok_or_else(|| {
                    CoreError::PairingFailed("missing SRP state in M2".to_string())
                })?;
                let client_m1 = srp.step(salt, server_b)?;
                let m3_body = encode_tlv8(&[
                    TlvItem::byte(TLV_STATE, 3),
                    TlvItem::new(TLV_PUBLIC_KEY, srp.public_key_a().to_vec()),
                    TlvItem::new(TLV_PROOF, client_m1.to_vec()),
                ]);
                self.tx_queue.push_back(build_http_post_tlv(
                    &self.host_header,
                    "/pair-setup",
                    &m3_body,
                ));
                self.state = PairSetupMachineState::WaitingM4;
                Ok(false)
            }
            PairSetupMachineState::WaitingM4 => {
                let is_transient = matches!(self.mode, PairSetupMode::TransientPin3939);
                let stage = if is_transient {
                    "Pair-Setup M4 (transient)"
                } else {
                    "Pair-Setup M4"
                };
                if status != 200 {
                    return Err(CoreError::PairingFailed(format!(
                        "POST /pair-setup M4 returned HTTP status {status}"
                    )));
                }
                let m4_tlv = decode_tlv8(&msg.body)?;
                check_tlv_error(stage, &m4_tlv)?;

                let server_m2 = m4_tlv.get(&TLV_PROOF).ok_or_else(|| {
                    CoreError::PairingFailed(
                        "Pair-Setup M4 missing server proof (0x04)".to_string(),
                    )
                })?;
                let srp = self.srp.as_ref().ok_or_else(|| {
                    CoreError::PairingFailed("missing SRP state in M4".to_string())
                })?;
                if !srp.verify_server_proof(server_m2) {
                    return Err(CoreError::PairingFailed(
                        "Pair-Setup M4 server proof M2 mismatch".to_string(),
                    ));
                }
                let session_k = srp.session_key().ok_or_else(|| {
                    CoreError::PairingFailed("SRP session key unavailable after M4".to_string())
                })?;

                if matches!(self.mode, PairSetupMode::TransientPin3939) {
                    let (write_key, read_key) = derive_hap_control_keys(session_k)?;
                    let trailing_rx_bytes = self.http_decoder.take_remaining();
                    self.state = PairSetupMachineState::Completed;
                    self.events.push_back(PairSetupEvent::Completed(
                        PairSetupMachineOutcome::Transient {
                            shared_secret: session_k.to_vec(),
                            write_key,
                            read_key,
                            trailing_rx_bytes,
                        },
                    ));
                    return Ok(true);
                }

                let encrypt_key = hkdf_sha512_32(
                    session_k,
                    b"Pair-Setup-Encrypt-Salt",
                    b"Pair-Setup-Encrypt-Info",
                )?;
                let controller_sign_key = hkdf_sha512_32(
                    session_k,
                    b"Pair-Setup-Controller-Sign-Salt",
                    b"Pair-Setup-Controller-Sign-Info",
                )?;

                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed)?;
                let signing_key = SigningKey::from_bytes(&seed);
                let client_pub = signing_key.verifying_key().to_bytes();
                let client_uuid = generate_uuid_v4_with_rng(rng)?;

                let mut sig_data = Vec::with_capacity(32 + client_uuid.len() + 32);
                sig_data.extend_from_slice(&controller_sign_key);
                sig_data.extend_from_slice(client_uuid.as_bytes());
                sig_data.extend_from_slice(&client_pub);
                let client_sig = signing_key.sign(&sig_data);

                // Interactive /pair-pin-start on tvOS 27.2 rejects Tag 0x12 (TLV_ACL) with 0x07.
                let include_acl = match self.mode {
                    PairSetupMode::InteractiveOnScreenPin => false,
                    _ => self.include_screen_capture_acl,
                };

                let mut m5_items = vec![
                    TlvItem::new(TLV_IDENTIFIER, client_uuid.as_bytes().to_vec()),
                    TlvItem::new(TLV_PUBLIC_KEY, client_pub.to_vec()),
                    TlvItem::new(TLV_SIGNATURE, client_sig.to_bytes().to_vec()),
                ];
                if include_acl {
                    m5_items.push(TlvItem::new(TLV_ACL, screen_capture_acl_opack()));
                }
                let m5_sub_tlv = encode_tlv8(&m5_items);

                let aead = ChaCha20Poly1305::new(Key::from_slice(&encrypt_key));
                let m5_nonce = *b"\x00\x00\x00\x00PS-Msg05";
                let m5_encrypted = aead
                    .encrypt(
                        Nonce::from_slice(&m5_nonce),
                        Payload {
                            msg: &m5_sub_tlv,
                            aad: &[],
                        },
                    )
                    .map_err(|_| {
                        CoreError::Crypto("Pair-Setup M5 AEAD encryption failed".to_string())
                    })?;

                let m5_body = encode_tlv8(&[
                    TlvItem::byte(TLV_STATE, 5),
                    TlvItem::new(TLV_ENCRYPTED_DATA, m5_encrypted),
                ]);
                self.tx_queue.push_back(build_http_post_tlv(
                    &self.host_header,
                    "/pair-setup",
                    &m5_body,
                ));
                self.pending_identity = Some(PendingM5Identity {
                    seed,
                    client_pub,
                    client_uuid,
                });
                self.state = PairSetupMachineState::WaitingM6;
                Ok(false)
            }
            PairSetupMachineState::WaitingM6 => {
                if status != 200 {
                    return Err(CoreError::PairingFailed(format!(
                        "POST /pair-setup M6 returned HTTP status {status}"
                    )));
                }
                let m6_tlv = decode_tlv8(&msg.body)?;
                check_tlv_error("Pair-Setup M6 (ACL or signature rejected)", &m6_tlv)?;

                let srp = self.srp.as_ref().ok_or_else(|| {
                    CoreError::PairingFailed("missing SRP state in M6".to_string())
                })?;
                let session_k = srp.session_key().ok_or_else(|| {
                    CoreError::PairingFailed("SRP session key unavailable in M6".to_string())
                })?;
                let encrypt_key = hkdf_sha512_32(
                    session_k,
                    b"Pair-Setup-Encrypt-Salt",
                    b"Pair-Setup-Encrypt-Info",
                )?;
                let accessory_sign_key = hkdf_sha512_32(
                    session_k,
                    b"Pair-Setup-Accessory-Sign-Salt",
                    b"Pair-Setup-Accessory-Sign-Info",
                )?;

                let m6_enc = m6_tlv.get(&TLV_ENCRYPTED_DATA).ok_or_else(|| {
                    CoreError::PairingFailed(
                        "Pair-Setup M6 missing encrypted payload (0x05)".to_string(),
                    )
                })?;
                let aead = ChaCha20Poly1305::new(Key::from_slice(&encrypt_key));
                let m6_nonce = *b"\x00\x00\x00\x00PS-Msg06";
                let m6_plain = aead
                    .decrypt(
                        Nonce::from_slice(&m6_nonce),
                        Payload {
                            msg: m6_enc,
                            aad: &[],
                        },
                    )
                    .map_err(|_| {
                        CoreError::PairingFailed("Pair-Setup M6 AEAD decryption failed".to_string())
                    })?;

                let m6_sub = decode_tlv8(&m6_plain)?;
                let accessory_id_bytes = m6_sub.get(&TLV_IDENTIFIER).ok_or_else(|| {
                    CoreError::PairingFailed(
                        "Pair-Setup M6 sub-TLV missing identifier (0x01)".to_string(),
                    )
                })?;
                let accessory_pub_bytes = m6_sub.get(&TLV_PUBLIC_KEY).ok_or_else(|| {
                    CoreError::PairingFailed(
                        "Pair-Setup M6 sub-TLV missing public key (0x03)".to_string(),
                    )
                })?;
                let accessory_sig_bytes = m6_sub.get(&TLV_SIGNATURE).ok_or_else(|| {
                    CoreError::PairingFailed(
                        "Pair-Setup M6 sub-TLV missing signature (0x0A)".to_string(),
                    )
                })?;

                if accessory_pub_bytes.len() != 32 || accessory_sig_bytes.len() != 64 {
                    return Err(CoreError::PairingFailed(format!(
                        "Pair-Setup M6 invalid accessory key/sig lengths ({}/{})",
                        accessory_pub_bytes.len(),
                        accessory_sig_bytes.len()
                    )));
                }

                let mut acc_pub_arr = [0u8; 32];
                acc_pub_arr.copy_from_slice(accessory_pub_bytes);
                let mut acc_sig_arr = [0u8; 64];
                acc_sig_arr.copy_from_slice(accessory_sig_bytes);

                let verifying_key = VerifyingKey::from_bytes(&acc_pub_arr).map_err(|e| {
                    CoreError::PairingFailed(format!("invalid M6 accessory Ed25519 key: {e}"))
                })?;
                let signature = Signature::from_bytes(&acc_sig_arr);

                let mut expected_sig_data =
                    Vec::with_capacity(32 + accessory_id_bytes.len() + accessory_pub_bytes.len());
                expected_sig_data.extend_from_slice(&accessory_sign_key);
                expected_sig_data.extend_from_slice(accessory_id_bytes);
                expected_sig_data.extend_from_slice(accessory_pub_bytes);

                verifying_key
                    .verify_strict(&expected_sig_data, &signature)
                    .map_err(|e| {
                        CoreError::PairingFailed(format!(
                            "Pair-Setup M6 accessory Ed25519 signature verification failed: {e}"
                        ))
                    })?;

                let pending = self.pending_identity.take().ok_or_else(|| {
                    CoreError::PairingFailed("internal client identity missing in M6".to_string())
                })?;
                let accessory_id = String::from_utf8_lossy(accessory_id_bytes)
                    .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                    .to_string();

                let cred = DeviceCredential {
                    device_id: accessory_id.clone(),
                    device_name: accessory_id,
                    client_uuid: pending.client_uuid,
                    client_ltsk_hex: encode_hex(&pending.seed),
                    client_ltpk_hex: encode_hex(&pending.client_pub),
                    device_ltpk_hex: encode_hex(&acc_pub_arr),
                    paired_at_unix: self.paired_at_unix,
                };
                self.state = PairSetupMachineState::Completed;
                self.events
                    .push_back(PairSetupEvent::Completed(PairSetupMachineOutcome::Paired(
                        cred,
                    )));
                Ok(false)
            }
            other => Err(CoreError::Unsupported(format!(
                "PairSetupMachine received HTTP message in unexpected state {other:?}"
            ))),
        }
    }

    pub fn poll_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }

    pub fn poll_event(&mut self) -> Option<PairSetupEvent> {
        self.events.pop_front()
    }

    pub fn poll_timeout(&self) -> Option<TimestampNs> {
        match self.state {
            PairSetupMachineState::BackoffUntil { deadline_ns, .. } => Some(deadline_ns),
            _ => None,
        }
    }

    pub fn handle_timeout(
        &mut self,
        now_ns: TimestampNs,
        _rng: &mut dyn RngSource,
    ) -> Result<(), CoreError> {
        if let PairSetupMachineState::BackoffUntil {
            deadline_ns,
            attempt,
        } = self.state
        {
            if now_ns >= deadline_ns {
                let req = build_http_post_tlv(&self.host_header, "/pair-setup", &self.m1_body);
                self.tx_queue.push_back(req);
                self.state = PairSetupMachineState::WaitingM2 { attempt };
            }
        }
        Ok(())
    }
}

fn build_http_empty_post(host_header: &str, uri: &str) -> Vec<u8> {
    format!(
        "POST {uri} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: AirPlay/320.20\r\n\
         X-Apple-HKP: 3\r\n\
         Connection: keep-alive\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

pub(crate) fn build_http_post_tlv(host_header: &str, uri: &str, tlv_body: &[u8]) -> Vec<u8> {
    let hdr = format!(
        "POST {uri} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: AirPlay/320.20\r\n\
         X-Apple-HKP: 3\r\n\
         Connection: keep-alive\r\n\
         Content-Type: application/pairing+tlv8\r\n\
         Content-Length: {}\r\n\r\n",
        tlv_body.len()
    );
    let mut out = Vec::with_capacity(hdr.len() + tlv_body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(tlv_body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airplay2::hap::HapCodec;
    use crate::hex::decode_hex_vec;
    use crate::sans_io::DeterministicRng;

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

    #[test]
    fn test_rfc5054_3072_prime_bytes_matches_hex() {
        let decoded = decode_hex_vec(RFC5054_3072_PRIME_HEX).expect("valid prime hex");
        assert_eq!(decoded.as_slice(), &RFC5054_3072_PRIME_BYTES);
    }

    #[test]
    fn test_pair_setup_machine_transient_3939_and_boundary_preservation() {
        let mut rng = DeterministicRng::new(0x1111_2222_3333_4444);
        let mut machine = PairSetupMachine::new(
            "192.0.2.55:7000",
            PairSetupMode::TransientPin3939,
            true,
            1_760_000_000,
        );
        machine.start(0, &mut rng).expect("start");
        let m1_raw = machine.poll_tx().expect("M1");
        let m1_tlv = decode_tlv8(&extract_http_body(&m1_raw)).expect("tlv");
        assert_eq!(m1_tlv.get(&TLV_STATE).expect("m1 state"), &[1]);
        assert_eq!(
            m1_tlv.get(&TLV_FLAGS).expect("m1 flags"),
            &PAIRING_FLAG_TRANSIENT.to_le_bytes()
        );

        let n = srp_modulus_n();
        let g = srp_generator_g();
        let k = srp_multiplier_k();
        let salt = [0x42u8; 16];
        let ip_hash = Sha512::digest(format!("{SRP_USERNAME}:{TRANSIENT_PAIRING_PIN}").as_bytes());
        let mut hx = Sha512::new();
        hx.update(salt);
        hx.update(ip_hash);
        let x = BigUint::from_bytes_be(&hx.finalize());
        let v = g.modpow(&x, &n);
        let b = BigUint::from_bytes_be(&[0x55u8; 32]);
        let server_b = ((&k * &v) + g.modpow(&b, &n)) % &n;

        let m2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, biguint_to_pad384(&server_b).to_vec()),
        ]));
        machine
            .handle_rx(10_000_000, &m2_http, &mut rng)
            .expect("M2");
        let m3_raw = machine.poll_tx().expect("M3");
        let m3_tlv = decode_tlv8(&extract_http_body(&m3_raw)).expect("m3 tlv");
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("m3 public key");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("m3 proof");

        let mut hu = Sha512::new();
        hu.update(pad_a);
        hu.update(biguint_to_pad384(&server_b));
        let u = BigUint::from_bytes_be(&hu.finalize());
        let s_srv = ((BigUint::from_bytes_be(pad_a) * v.modpow(&u, &n)) % &n).modpow(&b, &n);
        let srv_k = Sha512::digest(biguint_to_pad384(&s_srv));

        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(client_m1);
        hm2.update(srv_k);
        let m4_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::new(TLV_PROOF, hm2.finalize().to_vec()),
        ]));

        // Append a HAP-encrypted frame right behind M4 HTTP response to verify exact upgrade boundary!
        let (c2s, s2c) = derive_hap_control_keys(&srv_k).expect("hap keys");
        let mut srv_hap = HapCodec::new(&s2c, &c2s);
        let early_hap = srv_hap.encrypt_bytes(b"RTSP/1.0 200 OK\r\n").expect("hap");
        let mut combined = m4_http;
        combined.extend_from_slice(&early_hap);

        machine
            .handle_rx(20_000_000, &combined, &mut rng)
            .expect("M4");
        let ev = machine.poll_event().expect("completed");
        match ev {
            PairSetupEvent::Completed(PairSetupMachineOutcome::Transient {
                shared_secret,
                write_key,
                read_key,
                trailing_rx_bytes,
            }) => {
                assert_eq!(shared_secret.as_slice(), srv_k.as_slice());
                assert_eq!(write_key, c2s);
                assert_eq!(read_key, s2c);
                assert_eq!(trailing_rx_bytes, early_hap);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn test_pair_setup_machine_interactive_pin_and_backoff_timer() {
        let mut rng = DeterministicRng::new(0x9999_8888_7777_6666);
        let pin = "7419";
        let atv_id = "AA:BB:CC:DD:EE:FF";
        let atv_ed = SigningKey::from_bytes(&[0x33u8; 32]);
        let atv_pub = atv_ed.verifying_key().to_bytes();

        let mut machine = PairSetupMachine::new(
            "192.0.2.55:7000",
            PairSetupMode::InteractiveOnScreenPin,
            true,
            1_760_000_123,
        );
        machine.start(100, &mut rng).expect("start");
        let pin_start = String::from_utf8(machine.poll_tx().expect("pin-start")).expect("utf8");
        assert!(pin_start.starts_with("POST /pair-pin-start HTTP/1.1"));

        machine
            .handle_rx(200, &http_tlv_ok(&[]), &mut rng)
            .expect("pin-start 200");
        assert_eq!(machine.poll_event(), Some(PairSetupEvent::PinRequired));
        assert_eq!(machine.state(), &PairSetupMachineState::WaitingPinInput);

        machine.supply_pin(300, pin, &mut rng).expect("supply pin");
        let _m1 = machine.poll_tx().expect("M1");

        // Receiver responds with TLV_ERR_BACKOFF (0x03) -> deterministic 1500ms timer, zero sleep!
        let backoff_resp = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::byte(TLV_ERROR, TLV_ERR_BACKOFF),
        ]));
        machine
            .handle_rx(1_000, &backoff_resp, &mut rng)
            .expect("backoff");
        assert_eq!(machine.poll_timeout(), Some(1_000 + PAIR_SETUP_BACKOFF_NS));
        assert!(machine.poll_tx().is_none());

        // Firing before deadline is a no-op
        machine
            .handle_timeout(1_000 + PAIR_SETUP_BACKOFF_NS - 1, &mut rng)
            .expect("early");
        assert!(machine.poll_tx().is_none());

        // Firing at deadline retries M1
        machine
            .handle_timeout(1_000 + PAIR_SETUP_BACKOFF_NS, &mut rng)
            .expect("at deadline");
        assert_eq!(machine.poll_timeout(), None);
        assert!(machine.poll_tx().is_some());

        // Now complete M2 -> M6
        let n = srp_modulus_n();
        let g = srp_generator_g();
        let k = srp_multiplier_k();
        let salt = [0x12u8; 16];
        let ip_hash = Sha512::digest(format!("{SRP_USERNAME}:{pin}").as_bytes());
        let mut hx = Sha512::new();
        hx.update(salt);
        hx.update(ip_hash);
        let x = BigUint::from_bytes_be(&hx.finalize());
        let v = g.modpow(&x, &n);
        let b = BigUint::from_bytes_be(&[0x44u8; 32]);
        let server_b = ((&k * &v) + g.modpow(&b, &n)) % &n;
        let pad_b = biguint_to_pad384(&server_b);

        let m2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, pad_b.to_vec()),
        ]));
        machine
            .handle_rx(1_600_000_000, &m2_http, &mut rng)
            .expect("M2");
        let m3_raw = machine.poll_tx().expect("M3");
        let m3_tlv = decode_tlv8(&extract_http_body(&m3_raw)).expect("m3 tlv");
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("m3 public key");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("m3 proof");

        let mut hu = Sha512::new();
        hu.update(pad_a);
        hu.update(pad_b);
        let u = BigUint::from_bytes_be(&hu.finalize());
        let s_srv = ((BigUint::from_bytes_be(pad_a) * v.modpow(&u, &n)) % &n).modpow(&b, &n);
        let srv_k = Sha512::digest(biguint_to_pad384(&s_srv));

        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(client_m1);
        hm2.update(srv_k);
        let m4_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::new(TLV_PROOF, hm2.finalize().to_vec()),
        ]));
        machine
            .handle_rx(1_700_000_000, &m4_http, &mut rng)
            .expect("M4");

        let m5_raw = machine.poll_tx().expect("M5");
        let m5_tlv = decode_tlv8(&extract_http_body(&m5_raw)).expect("m5 tlv");
        let enc_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )
        .expect("enc key");
        let acc_sign_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )
        .expect("acc sign key");
        let aead = ChaCha20Poly1305::new(Key::from_slice(&enc_key));
        let m5_plain = aead
            .decrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg05"),
                Payload {
                    msg: m5_tlv.get(&TLV_ENCRYPTED_DATA).expect("m5 enc data"),
                    aad: &[],
                },
            )
            .expect("m5 decrypt");
        let m5_sub = decode_tlv8(&m5_plain).expect("m5 sub tlv");
        // InteractiveOnScreenPin omits TLV_ACL (tvOS 27.2 quirk)
        assert!(!m5_sub.contains_key(&TLV_ACL));

        let mut acc_sig_msg = Vec::new();
        acc_sig_msg.extend_from_slice(&acc_sign_key);
        acc_sig_msg.extend_from_slice(atv_id.as_bytes());
        acc_sig_msg.extend_from_slice(&atv_pub);
        let acc_sig = atv_ed.sign(&acc_sig_msg);
        let m6_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, atv_pub.to_vec()),
            TlvItem::new(TLV_SIGNATURE, acc_sig.to_bytes().to_vec()),
        ]);
        let m6_enc = aead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg06"),
                Payload {
                    msg: &m6_sub,
                    aad: &[],
                },
            )
            .expect("m6 encrypt");
        let m6_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 6),
            TlvItem::new(TLV_ENCRYPTED_DATA, m6_enc),
        ]));
        machine
            .handle_rx(1_800_000_000, &m6_http, &mut rng)
            .expect("M6");

        match machine.poll_event().expect("paired") {
            PairSetupEvent::Completed(PairSetupMachineOutcome::Paired(cred)) => {
                assert_eq!(cred.device_id, atv_id);
                assert_eq!(cred.paired_at_unix, 1_760_000_123);
                assert_eq!(cred.device_ltpk_hex, encode_hex(&atv_pub));
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn test_pair_setup_machine_explicit_pin_includes_opack_acl() {
        let mut rng = DeterministicRng::new(0x1234_5678_9ABC_DEF0);
        let pin = "2468";
        let atv_id = "11:22:33:44:55:66";
        let atv_ed = SigningKey::from_bytes(&[0x21u8; 32]);
        let atv_pub = atv_ed.verifying_key().to_bytes();

        let mut machine = PairSetupMachine::new(
            "192.0.2.55:7000",
            PairSetupMode::ExplicitPin(pin.to_string()),
            true,
            1_760_000_999,
        );
        machine.start(0, &mut rng).expect("start");
        let m1_raw = machine.poll_tx().expect("M1");
        let m1_tlv = decode_tlv8(&extract_http_body(&m1_raw)).expect("m1 tlv");
        assert_eq!(m1_tlv.get(&TLV_STATE).expect("m1 state"), &[1]);
        assert!(!m1_tlv.contains_key(&TLV_FLAGS));

        let n = srp_modulus_n();
        let g = srp_generator_g();
        let k = srp_multiplier_k();
        let salt = [0x22u8; 16];
        let ip_hash = Sha512::digest(format!("{SRP_USERNAME}:{pin}").as_bytes());
        let mut hx = Sha512::new();
        hx.update(salt);
        hx.update(ip_hash);
        let x = BigUint::from_bytes_be(&hx.finalize());
        let v = g.modpow(&x, &n);
        let b = BigUint::from_bytes_be(&[0x66u8; 32]);
        let server_b = ((&k * &v) + g.modpow(&b, &n)) % &n;
        let pad_b = biguint_to_pad384(&server_b);

        let m2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, pad_b.to_vec()),
        ]));
        machine.handle_rx(100, &m2_http, &mut rng).expect("M2");
        let m3_raw = machine.poll_tx().expect("M3");
        let m3_tlv = decode_tlv8(&extract_http_body(&m3_raw)).expect("m3 tlv");
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("m3 public key");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("m3 proof");

        let mut hu = Sha512::new();
        hu.update(pad_a);
        hu.update(pad_b);
        let u = BigUint::from_bytes_be(&hu.finalize());
        let s_srv = ((BigUint::from_bytes_be(pad_a) * v.modpow(&u, &n)) % &n).modpow(&b, &n);
        let srv_k = Sha512::digest(biguint_to_pad384(&s_srv));

        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(client_m1);
        hm2.update(srv_k);
        let m4_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::new(TLV_PROOF, hm2.finalize().to_vec()),
        ]));
        machine.handle_rx(200, &m4_http, &mut rng).expect("M4");

        let m5_raw = machine.poll_tx().expect("M5");
        let m5_tlv = decode_tlv8(&extract_http_body(&m5_raw)).expect("m5 tlv");
        let enc_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )
        .expect("enc key");
        let acc_sign_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )
        .expect("acc sign key");
        let aead = ChaCha20Poly1305::new(Key::from_slice(&enc_key));
        let m5_plain = aead
            .decrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg05"),
                Payload {
                    msg: m5_tlv.get(&TLV_ENCRYPTED_DATA).expect("m5 enc data"),
                    aad: &[],
                },
            )
            .expect("m5 decrypt");
        let m5_sub = decode_tlv8(&m5_plain).expect("m5 sub tlv");
        assert_eq!(
            m5_sub.get(&TLV_ACL).expect("m5 acl"),
            &screen_capture_acl_opack()
        );

        let mut acc_sig_msg = Vec::new();
        acc_sig_msg.extend_from_slice(&acc_sign_key);
        acc_sig_msg.extend_from_slice(atv_id.as_bytes());
        acc_sig_msg.extend_from_slice(&atv_pub);
        let acc_sig = atv_ed.sign(&acc_sig_msg);
        let m6_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, atv_pub.to_vec()),
            TlvItem::new(TLV_SIGNATURE, acc_sig.to_bytes().to_vec()),
        ]);
        let m6_enc = aead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg06"),
                Payload {
                    msg: &m6_sub,
                    aad: &[],
                },
            )
            .expect("m6 encrypt");
        let m6_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 6),
            TlvItem::new(TLV_ENCRYPTED_DATA, m6_enc),
        ]));
        machine.handle_rx(300, &m6_http, &mut rng).expect("M6");

        assert!(matches!(
            machine.poll_event(),
            Some(PairSetupEvent::Completed(PairSetupMachineOutcome::Paired(c))) if c.device_id == atv_id
        ));
    }

    #[test]
    fn test_pair_setup_machine_transitions_to_failed_on_m4_tlv_error_and_m6_sig_failure() {
        use crate::airplay2::tlv8::TLV_ERR_AUTHENTICATION;

        let pin = "2468";
        let n = srp_modulus_n();
        let g = srp_generator_g();
        let k = srp_multiplier_k();
        let salt = [0x22u8; 16];
        let ip_hash = Sha512::digest(format!("{SRP_USERNAME}:{pin}").as_bytes());
        let mut hx = Sha512::new();
        hx.update(salt);
        hx.update(ip_hash);
        let x = BigUint::from_bytes_be(&hx.finalize());
        let v = g.modpow(&x, &n);
        let b = BigUint::from_bytes_be(&[0x66u8; 32]);
        let server_b = ((&k * &v) + g.modpow(&b, &n)) % &n;
        let pad_b = biguint_to_pad384(&server_b);

        // 1) M4 TLV_ERR_AUTHENTICATION transitions state to Failed
        let mut rng_m4 = DeterministicRng::new(0xAAAA_BBBB_CCCC_DDDD);
        let mut m_m4 = PairSetupMachine::new(
            "192.0.2.55:7000",
            PairSetupMode::ExplicitPin(pin.to_string()),
            true,
            1_760_000_000,
        );
        m_m4.start(0, &mut rng_m4).expect("start");
        let _ = m_m4.poll_tx().expect("M1");
        let m2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, pad_b.to_vec()),
        ]));
        m_m4.handle_rx(100, &m2_http, &mut rng_m4).expect("M2");
        let _ = m_m4.poll_tx().expect("M3");
        let m4_err_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::byte(TLV_ERROR, TLV_ERR_AUTHENTICATION),
        ]));
        assert!(matches!(
            m_m4.handle_rx(200, &m4_err_http, &mut rng_m4),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(m_m4.state(), PairSetupMachineState::Failed(_)));

        // 2) M6 invalid Ed25519 signature transitions state to Failed
        let mut rng_m6 = DeterministicRng::new(0x1111_2222_3333_4444);
        let atv_id = "11:22:33:44:55:66";
        let atv_ed = SigningKey::from_bytes(&[0x21u8; 32]);
        let atv_pub = atv_ed.verifying_key().to_bytes();

        let mut m_m6 = PairSetupMachine::new(
            "192.0.2.55:7000",
            PairSetupMode::ExplicitPin(pin.to_string()),
            true,
            1_760_000_000,
        );
        m_m6.start(0, &mut rng_m6).expect("start");
        let _ = m_m6.poll_tx().expect("M1");
        m_m6.handle_rx(100, &m2_http, &mut rng_m6).expect("M2");
        let m3_raw = m_m6.poll_tx().expect("M3");
        let m3_tlv = decode_tlv8(&extract_http_body(&m3_raw)).expect("m3 tlv");
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("m3 public key");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("m3 proof");

        let mut hu = Sha512::new();
        hu.update(pad_a);
        hu.update(pad_b);
        let u = BigUint::from_bytes_be(&hu.finalize());
        let s_srv = ((BigUint::from_bytes_be(pad_a) * v.modpow(&u, &n)) % &n).modpow(&b, &n);
        let srv_k = Sha512::digest(biguint_to_pad384(&s_srv));

        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(client_m1);
        hm2.update(srv_k);
        let m4_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 4),
            TlvItem::new(TLV_PROOF, hm2.finalize().to_vec()),
        ]));
        m_m6.handle_rx(200, &m4_http, &mut rng_m6).expect("M4");
        let _ = m_m6.poll_tx().expect("M5");

        let enc_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )
        .expect("enc key");
        let acc_sign_key = hkdf_sha512_32(
            &srv_k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )
        .expect("acc sign key");
        let aead = ChaCha20Poly1305::new(Key::from_slice(&enc_key));

        let mut acc_sig_msg = Vec::new();
        acc_sig_msg.extend_from_slice(&acc_sign_key);
        acc_sig_msg.extend_from_slice(atv_id.as_bytes());
        acc_sig_msg.extend_from_slice(&atv_pub);
        let mut bad_sig = atv_ed.sign(&acc_sig_msg).to_bytes();
        bad_sig[0] ^= 0xFF;

        let m6_sub = encode_tlv8(&[
            TlvItem::new(TLV_IDENTIFIER, atv_id.as_bytes().to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, atv_pub.to_vec()),
            TlvItem::new(TLV_SIGNATURE, bad_sig.to_vec()),
        ]);
        let m6_enc = aead
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg06"),
                Payload {
                    msg: &m6_sub,
                    aad: &[],
                },
            )
            .expect("m6 encrypt");
        let m6_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 6),
            TlvItem::new(TLV_ENCRYPTED_DATA, m6_enc),
        ]));
        assert!(matches!(
            m_m6.handle_rx(300, &m6_http, &mut rng_m6),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(m_m6.state(), PairSetupMachineState::Failed(_)));
    }

    #[test]
    fn test_read_http_response_exact_rejects_duplicate_and_non_digit_content_length() {
        let mut dup: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nContent-Length: 0\r\n\r\n";
        assert!(matches!(
            read_http_response_exact(&mut dup),
            Err(CoreError::ProtocolParse(_))
        ));

        let mut plus: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc";
        assert!(matches!(
            read_http_response_exact(&mut plus),
            Err(CoreError::ProtocolParse(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_credential_vault_save_atomic_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "throwbeam-cred-vault-test-{}-{nonce}",
            std::process::id()
        ));
        let vault_path = dir.join("credentials.json");

        let mut vault = CredentialVault::default();
        vault.put(
            DeviceCredential {
                device_id: "02:AA:BB:CC:DD:01".to_string(),
                device_name: "Living Room".to_string(),
                client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
                client_ltsk_hex: "11".repeat(32),
                client_ltpk_hex: "22".repeat(32),
                device_ltpk_hex: "33".repeat(32),
                paired_at_unix: 1_760_000_000,
            },
            None,
        );

        vault.save(&vault_path).expect("save new credential vault");

        let mode = fs::metadata(&vault_path)
            .expect("vault metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "newly created credential vault must be 0o600");

        let loaded = CredentialVault::load(&vault_path).expect("load saved vault");
        let cred = loaded.get("02:AA:BB:CC:DD:01").expect("stored cred");
        assert_eq!(cred.device_name, "Living Room");
        assert_eq!(cred.client_ltsk_hex, "11".repeat(32));

        // No temporary sibling file should remain after atomic rename.
        let entries: Vec<String> = fs::read_dir(&dir)
            .expect("read test dir")
            .map(|e| {
                e.expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(entries, vec!["credentials.json".to_string()]);

        // Overwriting a pre-existing world-readable file must atomically replace it with 0o600.
        fs::set_permissions(&vault_path, fs::Permissions::from_mode(0o644))
            .expect("widen permissions to simulate legacy file");
        vault.put(
            DeviceCredential {
                device_id: "02:AA:BB:CC:DD:01".to_string(),
                device_name: "Living Room Updated".to_string(),
                client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
                client_ltsk_hex: "44".repeat(32),
                client_ltpk_hex: "55".repeat(32),
                device_ltpk_hex: "66".repeat(32),
                paired_at_unix: 1_760_000_123,
            },
            None,
        );
        vault.save(&vault_path).expect("atomic overwrite vault");

        let updated_mode = fs::metadata(&vault_path)
            .expect("updated metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            updated_mode, 0o600,
            "overwritten credential vault must atomically enforce 0o600"
        );
        let reloaded = CredentialVault::load(&vault_path).expect("reload updated vault");
        assert_eq!(
            reloaded
                .get("02:AA:BB:CC:DD:01")
                .expect("updated cred")
                .device_name,
            "Living Room Updated"
        );

        fs::remove_dir_all(&dir).expect("clean up test dir");
    }
}
