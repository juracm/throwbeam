// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! RFC 5054 3072-bit SRP-6a HomeKit HAP `Pair-Setup` (`M1`–`M6` persistent and `3939` transient)
//! state machine and JSON credential vault persistence.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{CtSelect, Limb, Odd, U3072};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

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

/// Compile-time validated odd RFC 5054 3072-bit safe prime modulus `N`.
const SRP_MODULUS_ODD: Odd<U3072> = Odd::<U3072>::from_be_hex(RFC5054_3072_PRIME_HEX);

/// Returns cached constant-time Montgomery parameters for the RFC 5054 3072-bit prime `N`.
pub fn srp_monty_params() -> &'static FixedMontyParams<{ U3072::LIMBS }> {
    static PARAMS: OnceLock<FixedMontyParams<{ U3072::LIMBS }>> = OnceLock::new();
    PARAMS.get_or_init(|| FixedMontyParams::new_vartime(SRP_MODULUS_ODD))
}

/// Returns the RFC 5054 3072-bit prime `N` as a fixed-width `U3072`.
pub fn srp_modulus_n() -> U3072 {
    SRP_MODULUS_ODD.get_copy()
}

/// Returns the RFC 5054 3072-bit generator `g = 5` as a fixed-width `U3072`.
pub fn srp_generator_g() -> U3072 {
    U3072::from_u32(SRP_GENERATOR)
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

/// Serializes a fixed-width `U3072` into a 384-byte big-endian array without heap allocation.
pub fn u3072_to_pad384(val: &U3072) -> [u8; 384] {
    let mut out = [0u8; 384];
    let (chunks, _) = out.as_chunks_mut::<{ Limb::BYTES }>();
    for (limb, chunk) in val.as_limbs().iter().rev().zip(chunks.iter_mut()) {
        *chunk = limb.to_be_bytes();
    }
    out
}

/// Decodes a big-endian byte slice (`<= 384` bytes) into a fixed-width `U3072`, zero-padding on
/// the left and scrubbing the temporary stack buffer before returning.
pub fn u3072_from_be_bytes(bytes: &[u8]) -> Result<U3072, CoreError> {
    if bytes.len() > 384 {
        return Err(CoreError::PairingFailed(format!(
            "SRP integer length {} exceeds 384-byte U3072 modulus width",
            bytes.len()
        )));
    }
    let mut padded = Zeroizing::new([0u8; 384]);
    padded[384 - bytes.len()..].copy_from_slice(bytes);
    Ok(U3072::from_be_slice(padded.as_slice()))
}

/// Computes SRP-6a multiplier `k = SHA512(pad384(N) || pad384(g))`.
pub fn srp_multiplier_k() -> U3072 {
    let g_bytes = u3072_to_pad384(&srp_generator_g());
    let mut hasher = Sha512::new();
    hasher.update(RFC5054_3072_PRIME_BYTES);
    hasher.update(g_bytes);
    let digest = hasher.finalize();
    let mut padded = [0u8; 384];
    padded[384 - 64..].copy_from_slice(&digest);
    U3072::from_be_slice(&padded)
}

/// RFC 5054 3072-bit SRP-6a client implementing constant-time, zeroizing HomeKit HAP Pair-Setup math.
pub struct SrpClient {
    username: String,
    password: String,
    a: U3072,
    a_bits: u32,
    pub_a: [u8; 384],
    session_key: Option<[u8; 64]>,
    expected_m2: Option<[u8; 64]>,
}

impl fmt::Debug for SrpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SrpClient")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("a", &"[REDACTED]")
            .field("has_session_key", &self.session_key.is_some())
            .field("has_expected_m2", &self.expected_m2.is_some())
            .finish()
    }
}

impl Drop for SrpClient {
    fn drop(&mut self) {
        self.password.zeroize();
        self.a.zeroize();
        self.session_key.zeroize();
        self.expected_m2.zeroize();
    }
}

impl SrpClient {
    /// Initializes a new SRP-6a client with a fresh 256-bit cryptographic random ephemeral `a`.
    pub fn new(pin: &str) -> Result<Self, CoreError> {
        Self::with_rng(pin, &mut OsRng)
    }

    /// Initializes a new SRP-6a client using an injected [`RngSource`].
    pub fn with_rng(pin: &str, rng: &mut dyn RngSource) -> Result<Self, CoreError> {
        let mut priv_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *priv_bytes)?;
        Self::with_private_key(pin, &*priv_bytes)
    }

    /// Initializes an SRP-6a client with explicit ephemeral private bytes (useful for deterministic tests).
    pub fn with_private_key(pin: &str, priv_a_bytes: &[u8]) -> Result<Self, CoreError> {
        if priv_a_bytes.is_empty() || priv_a_bytes.len() > 384 {
            return Err(CoreError::InvalidArgument(format!(
                "invalid SRP ephemeral private key length: {} bytes (expected 1..=384)",
                priv_a_bytes.len()
            )));
        }
        let params = srp_monty_params();
        let mut a_raw = u3072_from_be_bytes(priv_a_bytes)?;
        let mut a_rem = a_raw.rem(SRP_MODULUS_ODD.as_nz_ref());
        a_raw.zeroize();
        let a = a_rem.ct_select(&U3072::ONE, a_rem.is_zero());
        a_rem.zeroize();
        // Public exponent bound derived strictly from the public input slice width (e.g., 256 bits).
        let a_bits = ((priv_a_bytes.len() as u32).saturating_mul(8)).min(U3072::BITS);

        let g_monty = FixedMontyForm::new(&srp_generator_g(), params);
        let pub_a_u3072 = g_monty.pow_bounded_exp(&a, a_bits).retrieve();
        let pub_a = u3072_to_pad384(&pub_a_u3072);

        Ok(Self {
            username: SRP_USERNAME.to_string(),
            password: pin.to_string(),
            a,
            a_bits,
            pub_a,
            session_key: None,
            expected_m2: None,
        })
    }

    /// Returns the 384-byte client ephemeral public key `A = g^a mod N`.
    pub fn public_key_a(&self) -> [u8; 384] {
        self.pub_a
    }

    /// Processes server `salt` (1..=64 bytes, normally 16 bytes) and server public key `B`
    /// (1..=384 bytes, strictly `0 < B < N`), returning the 64-byte client proof `M1` using
    /// the Apple HomeKit unpadded-`g` hash convention.
    pub fn step(&mut self, salt: &[u8], server_b_bytes: &[u8]) -> Result<[u8; 64], CoreError> {
        if salt.is_empty() || salt.len() > 64 {
            return Err(CoreError::PairingFailed(format!(
                "invalid SRP salt length: {} bytes (expected 1..=64)",
                salt.len()
            )));
        }
        if server_b_bytes.is_empty() || server_b_bytes.len() > 384 {
            return Err(CoreError::PairingFailed(format!(
                "invalid SRP server public key B length: {} bytes (expected 1..=384)",
                server_b_bytes.len()
            )));
        }

        let n = srp_modulus_n();
        let server_b = u3072_from_be_bytes(server_b_bytes)?;
        if server_b >= n {
            return Err(CoreError::PairingFailed(
                "invalid SRP server public key: B >= N".to_string(),
            ));
        }
        if server_b.is_zero().to_bool() {
            return Err(CoreError::PairingFailed(
                "invalid SRP server public key: B mod N == 0".to_string(),
            ));
        }

        let pad_a = self.pub_a;
        let pad_b = u3072_to_pad384(&server_b);

        // u = SHA512(pad384(A) || pad384(B))
        let mut h_u = Sha512::new();
        h_u.update(pad_a);
        h_u.update(pad_b);
        let u_digest = h_u.finalize();
        let u = u3072_from_be_bytes(&u_digest)?;
        if u.is_zero().to_bool() {
            return Err(CoreError::PairingFailed(
                "invalid SRP scrambler: u == 0".to_string(),
            ));
        }

        // x = SHA512(s || SHA512("Pair-Setup:" || PIN))
        let mut h_ip = Sha512::new();
        h_ip.update(self.username.as_bytes());
        h_ip.update(b":");
        h_ip.update(self.password.as_bytes());
        let mut ip_digest = h_ip.finalize();

        let mut h_x = Sha512::new();
        h_x.update(salt);
        h_x.update(ip_digest);
        ip_digest.zeroize();
        let mut x_digest = h_x.finalize();
        let mut x = u3072_from_be_bytes(&x_digest)?;
        x_digest.zeroize();

        let params = srp_monty_params();
        let g_monty = FixedMontyForm::new(&srp_generator_g(), params);
        let k_monty = FixedMontyForm::new(&srp_multiplier_k(), params);
        let b_monty = FixedMontyForm::new(&server_b, params);

        // v = g^x mod N (constant-time bounded 512-bit exponentiation over SHA-512 output)
        let mut v_monty = g_monty.pow_bounded_exp(&x, 512);
        let mut kv_monty = k_monty * v_monty;
        v_monty.zeroize();

        // base = (B - k*v) mod N in constant-time Montgomery arithmetic
        let mut base_monty = b_monty - kv_monty;
        kv_monty.zeroize();
        if base_monty.as_montgomery().is_zero().to_bool() {
            x.zeroize();
            base_monty.zeroize();
            return Err(CoreError::PairingFailed(
                "invalid SRP base: (B - k*v) mod N == 0".to_string(),
            ));
        }

        // exp = a + u * x (both u and x are 512-bit, so u*x < 2^1024 fits strictly inside U3072)
        let mut ux = u.wrapping_mul(&x);
        x.zeroize();
        let (mut exp, carry) = self.a.carrying_add(&ux, Limb::ZERO);
        let mut shared_s_monty = if carry.0 == 0 {
            let exp_bits = self.a_bits.max(1024).saturating_add(1).min(U3072::BITS);
            base_monty.pow_bounded_exp(&exp, exp_bits)
        } else {
            let mut s_a = base_monty.pow_bounded_exp(&self.a, self.a_bits);
            let mut s_ux = base_monty.pow_bounded_exp(&ux, 1024);
            let prod = s_a * s_ux;
            s_a.zeroize();
            s_ux.zeroize();
            prod
        };
        ux.zeroize();
        exp.zeroize();
        base_monty.zeroize();

        let mut shared_s = shared_s_monty.retrieve();
        shared_s_monty.zeroize();
        let pad_s = Zeroizing::new(u3072_to_pad384(&shared_s));
        shared_s.zeroize();

        // K = SHA512(pad384(S))
        let mut k_digest = Sha512::digest(pad_s.as_slice());
        let mut session_k = [0u8; 64];
        session_k.copy_from_slice(&k_digest);
        k_digest.zeroize();

        // Apple HomeKit M1 quirk: H(N) hashes pad384(N), while H(g) hashes unpadded 1-byte g (0x05)
        let h_n = Sha512::digest(RFC5054_3072_PRIME_BYTES);
        let h_g = Sha512::digest([SRP_GENERATOR as u8]);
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
        let mut m2_digest = h_m2.finalize();
        let mut m2 = [0u8; 64];
        m2.copy_from_slice(&m2_digest);
        m2_digest.zeroize();

        self.session_key = Some(session_k);
        self.expected_m2 = Some(m2);
        session_k.zeroize();
        m2.zeroize();
        Ok(m1)
    }

    /// Constant-time verification of the receiver's `M2` server proof via `subtle::ConstantTimeEq`.
    pub fn verify_server_proof(&self, server_m2: &[u8]) -> bool {
        let Some(expected) = &self.expected_m2 else {
            return false;
        };
        bool::from(expected.as_slice().ct_eq(server_m2))
    }

    /// Returns the 64-byte SRP session key `K` after [`SrpClient::step`].
    pub fn session_key(&self) -> Option<&[u8; 64]> {
        self.session_key.as_ref()
    }
}

/// Persisted long-term Ed25519 pairing credentials for an AirPlay 2 receiver.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl fmt::Debug for DeviceCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceCredential")
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("client_uuid", &self.client_uuid)
            .field("client_ltsk_hex", &"[REDACTED]")
            .field("client_ltpk_hex", &self.client_ltpk_hex)
            .field("device_ltpk_hex", &self.device_ltpk_hex)
            .field("paired_at_unix", &self.paired_at_unix)
            .finish()
    }
}

impl Drop for DeviceCredential {
    fn drop(&mut self) {
        self.client_ltsk_hex.zeroize();
    }
}

/// Maximum allowed credential vault file size on disk (`256 KiB`) to bound JSON parsing and memory.
pub const MAX_CREDENTIAL_VAULT_BYTES: usize = 256 * 1024;

/// JSON credential vault persisting paired receiver credentials (`0600` on Unix).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CredentialVault {
    pub devices: BTreeMap<String, DeviceCredential>,
}

impl CredentialVault {
    /// Resolves the default ThrowBeam credential vault path (`$XDG_CONFIG_HOME/throwbeam/credentials.json`
    /// or `$HOME/.config/throwbeam/credentials.json`), failing closed if neither environment variable
    /// is set to a non-empty absolute path (never falling back to the current working directory).
    pub fn default_path_checked() -> Result<PathBuf, CoreError> {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() && Path::new(trimmed).is_absolute() {
                return Ok(PathBuf::from(trimmed)
                    .join("throwbeam")
                    .join("credentials.json"));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() && Path::new(trimmed).is_absolute() {
                return Ok(PathBuf::from(trimmed)
                    .join(".config")
                    .join("throwbeam")
                    .join("credentials.json"));
            }
        }
        Err(CoreError::InvalidArgument(
            "cannot resolve credential vault path: neither XDG_CONFIG_HOME nor HOME is an absolute path"
                .to_string(),
        ))
    }

    /// Returns the default ThrowBeam credential vault path (`~/.config/throwbeam/credentials.json`),
    /// or an empty `PathBuf` (which fails closed in [`Self::load`] and [`Self::save`] instead of
    /// writing secrets into the current working directory) when neither `XDG_CONFIG_HOME` nor `HOME`
    /// is set to an absolute path. Prefer [`Self::default_path_checked`] in new callers.
    pub fn default_path() -> PathBuf {
        Self::default_path_checked().unwrap_or_default()
    }

    /// Inspects whether an existing credential vault file on Unix has loose permissions
    /// (`mode & 0o077 != 0`). Rejects symlinks and returns `Ok(false)` if the file does not exist
    /// or on non-Unix platforms.
    pub fn has_loose_permissions(path: &Path) -> Result<bool, CoreError> {
        if path.as_os_str().is_empty() {
            return Err(CoreError::InvalidArgument(
                "credential vault path cannot be empty (set XDG_CONFIG_HOME or HOME)".to_string(),
            ));
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(CoreError::InvalidArgument(format!(
                    "failed to inspect credential vault '{}': {e}",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(CoreError::InvalidArgument(format!(
                "refusing to inspect credential vault symlink '{}'",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Ok((meta.permissions().mode() & 0o077) != 0)
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            Ok(false)
        }
    }

    /// Loads an existing credential vault from disk, or returns an empty vault if the file does not exist.
    ///
    /// Security invariants:
    /// - Rejects empty paths, symlinks (`symlink_metadata` + `O_NOFOLLOW` on Unix), and non-regular files.
    /// - Bounds reads strictly to `<= MAX_CREDENTIAL_VAULT_BYTES` (`256 KiB`).
    /// - Wraps raw JSON buffers in [`Zeroizing`] so private signing seeds are scrubbed on drop.
    /// - On Unix, detects overly permissive modes (`mode & 0o077 != 0`), emits a warning, and
    ///   tightens the file mode to `0o600`.
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        if path.as_os_str().is_empty() {
            return Err(CoreError::InvalidArgument(
                "credential vault path cannot be empty (set XDG_CONFIG_HOME or HOME)".to_string(),
            ));
        }

        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(CoreError::InvalidArgument(format!(
                    "failed to inspect credential vault '{}': {e}",
                    path.display()
                )));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(CoreError::InvalidArgument(format!(
                "refusing to load credential vault symlink '{}'",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(CoreError::InvalidArgument(format!(
                "credential vault '{}' is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_CREDENTIAL_VAULT_BYTES as u64 {
            return Err(CoreError::InvalidArgument(format!(
                "credential vault '{}' size ({} bytes) exceeds {MAX_CREDENTIAL_VAULT_BYTES}-byte limit",
                path.display(),
                meta.len()
            )));
        }

        let mut open_opts = fs::OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = open_opts.open(path).map_err(|e| {
            CoreError::InvalidArgument(format!(
                "failed to open credential vault '{}': {e}",
                path.display()
            ))
        })?;

        let fd_meta = file.metadata().map_err(|e| {
            CoreError::InvalidArgument(format!(
                "failed to stat open credential vault '{}': {e}",
                path.display()
            ))
        })?;
        if !fd_meta.file_type().is_file() {
            return Err(CoreError::InvalidArgument(format!(
                "credential vault '{}' is not a regular file",
                path.display()
            )));
        }
        if fd_meta.len() > MAX_CREDENTIAL_VAULT_BYTES as u64 {
            return Err(CoreError::InvalidArgument(format!(
                "credential vault '{}' size ({} bytes) exceeds {MAX_CREDENTIAL_VAULT_BYTES}-byte limit",
                path.display(),
                fd_meta.len()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fd_meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                eprintln!(
                    "throwbeam: warning: credential vault '{}' has loose permissions (0o{mode:03o}); tightening to 0o600",
                    path.display()
                );
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            }
        }

        let mut raw_bytes = Zeroizing::new(Vec::with_capacity(
            (fd_meta.len() as usize).min(MAX_CREDENTIAL_VAULT_BYTES),
        ));
        file.take((MAX_CREDENTIAL_VAULT_BYTES as u64) + 1)
            .read_to_end(&mut raw_bytes)
            .map_err(|e| {
                CoreError::InvalidArgument(format!(
                    "failed to read credential vault '{}': {e}",
                    path.display()
                ))
            })?;
        if raw_bytes.len() > MAX_CREDENTIAL_VAULT_BYTES {
            return Err(CoreError::InvalidArgument(format!(
                "credential vault '{}' exceeded {MAX_CREDENTIAL_VAULT_BYTES}-byte read limit",
                path.display()
            )));
        }

        let owned_bytes = std::mem::take(&mut *raw_bytes);
        let raw = Zeroizing::new(String::from_utf8(owned_bytes).map_err(|e| {
            let mut invalid = e.into_bytes();
            invalid.zeroize();
            CoreError::ProtocolParse(format!(
                "credential vault '{}' is not valid UTF-8",
                path.display()
            ))
        })?);
        serde_json::from_str(&raw).map_err(|e| {
            CoreError::ProtocolParse(format!(
                "invalid credential vault JSON '{}': {e}",
                path.display()
            ))
        })
    }

    /// Atomically saves the credential vault to disk with owner-only (`0600` file, `0700` parent
    /// directory on Unix) permissions using exclusive temp-file creation (`O_CREAT | O_EXCL`).
    pub fn save(&self, path: &Path) -> Result<(), CoreError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

        if path.as_os_str().is_empty() {
            return Err(CoreError::InvalidArgument(
                "credential vault path cannot be empty (set XDG_CONFIG_HOME or HOME)".to_string(),
            ));
        }
        if let Ok(existing_meta) = fs::symlink_metadata(path) {
            if existing_meta.file_type().is_symlink() {
                return Err(CoreError::InvalidArgument(format!(
                    "refusing to overwrite credential vault symlink '{}'",
                    path.display()
                )));
            }
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let parent_existed = parent.exists();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                    if !parent_existed
                        || parent.file_name() == Some(std::ffi::OsStr::new("throwbeam"))
                    {
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = parent_existed;
                    fs::create_dir_all(parent)?;
                }
            }
        }
        let json =
            Zeroizing::new(serde_json::to_string_pretty(self).map_err(|e| {
                CoreError::ProtocolParse(format!("failed to serialize vault: {e}"))
            })?);

        let file_name = path.file_name().ok_or_else(|| {
            CoreError::InvalidArgument(format!(
                "credential vault path '{}' has no file name",
                path.display()
            ))
        })?;

        let mut created: Option<(PathBuf, fs::File)> = None;
        for _ in 0..16 {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut nonce = [0u8; 8];
            let _ = getrandom::getrandom(&mut nonce);
            let mut tmp_name = file_name.to_os_string();
            tmp_name.push(format!(
                ".{}.{}.{}.tmp",
                std::process::id(),
                seq,
                encode_hex(&nonce)
            ));
            let candidate = path.with_file_name(tmp_name);

            let mut opts = fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&candidate) {
                Ok(file) => {
                    created = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(CoreError::from(e)),
            }
        }
        let Some((tmp_path, mut file)) = created else {
            return Err(CoreError::from(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to create unique temporary credential vault file",
            )));
        };

        let write_res: Result<(), std::io::Error> = (|| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        drop(json);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::from(e));
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::from(e));
        }

        Ok(())
    }

    /// Returns the number of entries stored in this vault.
    pub fn len(&self) -> usize {
        self.devices.len()
    }

    /// Returns `true` if no credentials are stored in this vault.
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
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

    /// Removes all stored entries (canonical key and any `ip:port` alias entries) associated with
    /// `device_id_or_key` (matched case-insensitively). Returns `true` if at least one entry was removed.
    pub fn remove_device(&mut self, device_id_or_key: &str) -> bool {
        let needle = device_id_or_key.trim();
        if needle.is_empty() {
            return false;
        }
        let canonical_id = self
            .devices
            .iter()
            .find(|(k, v)| {
                k.eq_ignore_ascii_case(needle) || v.device_id.eq_ignore_ascii_case(needle)
            })
            .map(|(_, v)| v.device_id.clone());

        let before = self.devices.len();
        self.devices.retain(|k, v| {
            let matches_needle =
                k.eq_ignore_ascii_case(needle) || v.device_id.eq_ignore_ascii_case(needle);
            let matches_canonical = canonical_id.as_deref().is_some_and(|cid| {
                k.eq_ignore_ascii_case(cid) || v.device_id.eq_ignore_ascii_case(cid)
            });
            !(matches_needle || matches_canonical)
        });
        self.devices.len() < before
    }
}

/// Pair-Setup authentication mode.
#[derive(Clone, PartialEq, Eq)]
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

impl fmt::Debug for PairSetupMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InteractiveOnScreenPin => f.write_str("InteractiveOnScreenPin"),
            Self::ExplicitPin(_) => f.debug_tuple("ExplicitPin").field(&"[REDACTED]").finish(),
            Self::TransientPin3939 => f.write_str("TransientPin3939"),
        }
    }
}

impl Drop for PairSetupMode {
    fn drop(&mut self) {
        if let Self::ExplicitPin(pin) = self {
            pin.zeroize();
        }
    }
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

#[allow(deprecated)]
impl fmt::Debug for PairSetupOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Paired(cred) => f.debug_tuple("Paired").field(cred).finish(),
            Self::TransientSession { .. } => f
                .debug_struct("TransientSession")
                .field("shared_secret", &"[REDACTED]")
                .field("write_key", &"[REDACTED]")
                .field("read_key", &"[REDACTED]")
                .finish(),
        }
    }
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
        require_tlv_state("Pair-Setup M2 (transient)", &m2_tlv, 2)?;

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
        require_tlv_state("Pair-Setup M4 (transient)", &m4_tlv, 4)?;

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
                if err_bytes.as_slice() == [TLV_ERR_BACKOFF] && attempt < 2 {
                    std::thread::sleep(Duration::from_millis(1500));
                    continue;
                }
            }
            check_tlv_error("Pair-Setup M2", &m2_tlv)?;
            break;
        }
        require_tlv_state("Pair-Setup M2", &m2_tlv, 2)?;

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
        require_tlv_state("Pair-Setup M4", &m4_tlv, 4)?;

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
        let encrypt_key = Zeroizing::new(hkdf_sha512_32(
            session_k,
            b"Pair-Setup-Encrypt-Salt",
            b"Pair-Setup-Encrypt-Info",
        )?);
        let controller_sign_key = Zeroizing::new(hkdf_sha512_32(
            session_k,
            b"Pair-Setup-Controller-Sign-Salt",
            b"Pair-Setup-Controller-Sign-Info",
        )?);
        let accessory_sign_key = Zeroizing::new(hkdf_sha512_32(
            session_k,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )?);

        // Generate fresh long-term Ed25519 identity keypair + client UUID
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *seed)
            .map_err(|e| CoreError::Crypto(format!("CSPRNG failed for Ed25519 seed: {e}")))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let client_pub = signing_key.verifying_key().to_bytes();
        let client_uuid = generate_uuid_v4()?;

        let mut sig_data = Zeroizing::new(Vec::with_capacity(32 + client_uuid.len() + 32));
        sig_data.extend_from_slice(&*controller_sign_key);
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

        let aead = ChaCha20Poly1305::new(Key::from_slice(&*encrypt_key));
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
        require_tlv_state("Pair-Setup M6", &m6_tlv, 6)?;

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

        let mut expected_sig_data = Zeroizing::new(Vec::with_capacity(
            32 + accessory_id_bytes.len() + accessory_pub_bytes.len(),
        ));
        expected_sig_data.extend_from_slice(&*accessory_sign_key);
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

        let client_ltsk_hex = encode_hex(&*seed);

        Ok(DeviceCredential {
            device_id: accessory_id.clone(),
            device_name: accessory_id,
            client_uuid,
            client_ltsk_hex,
            client_ltpk_hex: encode_hex(&client_pub),
            device_ltpk_hex: encode_hex(&acc_pub_arr),
            paired_at_unix: now_unix,
        })
    }
}

/// Validates that `TLV_STATE` (`0x06`) is present and equals the exact 1-byte value `[expected]`.
pub(crate) fn require_tlv_state(
    stage: &str,
    tlv: &BTreeMap<u8, Vec<u8>>,
    expected: u8,
) -> Result<(), CoreError> {
    match tlv.get(&TLV_STATE).map(Vec::as_slice) {
        Some([state]) if *state == expected => Ok(()),
        Some(other) => Err(CoreError::PairingFailed(format!(
            "{stage} unexpected TLV_STATE {other:?} (expected [{expected}])"
        ))),
        None => Err(CoreError::PairingFailed(format!(
            "{stage} missing required TLV_STATE (expected {expected})"
        ))),
    }
}

/// Checks a decoded TLV8 map for `TLV_ERROR` (`0x07`) and returns an actionable error if present,
/// rejecting empty or malformed error payloads as well.
pub fn check_tlv_error(stage: &str, tlv: &BTreeMap<u8, Vec<u8>>) -> Result<(), CoreError> {
    if let Some(err_bytes) = tlv.get(&TLV_ERROR) {
        if err_bytes.len() != 1 {
            return Err(CoreError::PairingFailed(format!(
                "{stage} rejected with malformed TLV_ERROR payload ({} bytes)",
                err_bytes.len()
            )));
        }
        let code = err_bytes[0];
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
            TLV_ERR_BACKOFF => " (receiver requested pairing cooldown; wait a moment and retry)",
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
/// receiver (for example after a receiver reset or removed pairing) and the user should re-pair.
///
/// Note: Ed25519 identity key mismatches are classified separately by
/// [`is_identity_verification_mismatch_error`] so callers can display an explicit MitM / key-change
/// warning rather than silently downgrading or overwriting trust.
pub fn is_credential_rejected_error(err: &CoreError) -> bool {
    let CoreError::PairingFailed(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("pair-verify")
        && (lower.contains("0x02")
            || lower.contains("authentication")
            || lower.contains("status 401")
            || lower.contains("status 403")
            || lower.contains("status 470"))
}

/// Returns `true` when `err` indicates a receiver identity verification failure during Pair-Verify
/// (receiver Ed25519 signature or AEAD mismatch against the stored `device_ltpk_hex`).
///
/// Callers MUST NOT silently downgrade to transient PIN `3939` or auto-replace the stored
/// credential when this predicate is `true`; the user must explicitly forget/unpair the device first.
pub fn is_identity_verification_mismatch_error(err: &CoreError) -> bool {
    match err {
        CoreError::IdentityVerificationMismatch(_) => true,
        CoreError::PairingFailed(msg) => {
            let lower = msg.to_ascii_lowercase();
            lower.contains("pair-verify")
                && (lower.contains("signature")
                    || lower.contains("identity")
                    || lower.contains("mismatch")
                    || lower.contains("aead decryption failed"))
        }
        _ => false,
    }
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

/// Default total deadline for reading a complete synchronous HTTP/RTSP response (`15 s`),
/// preventing Slowloris trickle stalls across multiple per-read timeouts.
const HTTP_RESPONSE_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Initial body allocation cap (`16 KiB`) for incremental body growth in [`read_http_response_exact`].
const HTTP_BODY_INITIAL_CAP: usize = 16 * 1024;

/// Reads an HTTP/1.1 or RTSP/1.0 response reading headers byte-by-byte until `\r\n\r\n`
/// and then reading exact `Content-Length` bytes incrementally so the underlying socket stays
/// aligned to the very next byte (critical for in-place upgrade to HAP ChaCha20-Poly1305 framing)
/// without eager `4 MiB` pre-allocation or unbounded Slowloris hangs.
pub fn read_http_response_exact<S: Read>(stream: &mut S) -> Result<RawHttpResponse, CoreError> {
    read_http_response_exact_with_timeout(stream, HTTP_RESPONSE_TOTAL_TIMEOUT)
}

pub(crate) fn read_http_response_exact_with_timeout<S: Read>(
    stream: &mut S,
    total_timeout: Duration,
) -> Result<RawHttpResponse, CoreError> {
    let deadline = Instant::now() + total_timeout;
    let mut header_bytes = Vec::with_capacity(512);
    let mut one = [0u8; 1];

    loop {
        if Instant::now() >= deadline {
            return Err(CoreError::Network(
                "HTTP/RTSP response headers exceeded total read deadline".to_string(),
            ));
        }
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
    if status_line.is_empty()
        || status_line.contains('\r')
        || status_line.contains('\n')
        || status_line.starts_with(' ')
        || status_line.contains('\t')
    {
        return Err(CoreError::ProtocolParse(format!(
            "malformed HTTP/RTSP status line '{status_line}'"
        )));
    }
    let mut parts = status_line.split(' ');
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/") && !proto.starts_with("RTSP/") {
        return Err(CoreError::ProtocolParse(format!(
            "unexpected HTTP/RTSP response protocol prefix in '{status_line}'"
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

    let (headers, content_length) = parse_http_headers_and_content_length(lines)?;

    let mut body = Vec::with_capacity(content_length.min(HTTP_BODY_INITIAL_CAP));
    let mut chunk = [0u8; 8 * 1024];
    while body.len() < content_length {
        if Instant::now() >= deadline {
            return Err(CoreError::Network(
                "HTTP/RTSP response body exceeded total read deadline".to_string(),
            ));
        }
        let want = (content_length - body.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..want])?;
        if n == 0 {
            return Err(CoreError::Network(
                "unexpected EOF while reading HTTP/RTSP response body".to_string(),
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok((status_code, headers, body))
}

/// Decodes a 32-byte Ed25519 seed (or 64-byte Go-style seed||pub key) from hex into a `SigningKey`.
pub fn signing_key_from_hex(hex_str: &str) -> Result<SigningKey, CoreError> {
    if let Ok(mut seed32) = decode_hex_exact::<32>(hex_str) {
        let key = SigningKey::from_bytes(&seed32);
        seed32.zeroize();
        return Ok(key);
    }
    if let Ok(mut key64) = decode_hex_exact::<64>(hex_str) {
        let mut seed32 = [0u8; 32];
        seed32.copy_from_slice(&key64[..32]);
        key64.zeroize();
        let key = SigningKey::from_bytes(&seed32);
        seed32.zeroize();
        return Ok(key);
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
#[derive(Clone, PartialEq, Eq)]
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

impl fmt::Debug for PairSetupMachineOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Paired(cred) => f.debug_tuple("Paired").field(cred).finish(),
            Self::Transient {
                trailing_rx_bytes, ..
            } => f
                .debug_struct("Transient")
                .field("shared_secret", &"[REDACTED]")
                .field("write_key", &"[REDACTED]")
                .field("read_key", &"[REDACTED]")
                .field("trailing_rx_bytes_len", &trailing_rx_bytes.len())
                .finish(),
        }
    }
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

impl fmt::Debug for PendingM5Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingM5Identity")
            .field("seed", &"[REDACTED]")
            .field("client_pub", &encode_hex(&self.client_pub))
            .field("client_uuid", &self.client_uuid)
            .finish()
    }
}

impl Drop for PendingM5Identity {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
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
                let mut pin_trimmed = pin.trim().to_string();
                if pin_trimmed.is_empty() {
                    return Err(CoreError::InvalidArgument(
                        "pairing PIN cannot be empty".to_string(),
                    ));
                }
                let res = self.begin_m1(&pin_trimmed, false, rng);
                pin_trimmed.zeroize();
                res?;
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
                    if err_bytes.as_slice() == [TLV_ERR_BACKOFF] && attempt < 2 {
                        let backoff_ns = parse_tlv_retry_delay_ns(&m2_tlv);
                        self.state = PairSetupMachineState::BackoffUntil {
                            deadline_ns: now_ns.saturating_add(backoff_ns),
                            attempt: attempt + 1,
                        };
                        return Ok(true);
                    }
                }
                check_tlv_error(stage, &m2_tlv)?;
                require_tlv_state(stage, &m2_tlv, 2)?;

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
                require_tlv_state(stage, &m4_tlv, 4)?;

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

                let mut encrypt_key = hkdf_sha512_32(
                    session_k,
                    b"Pair-Setup-Encrypt-Salt",
                    b"Pair-Setup-Encrypt-Info",
                )?;
                let mut controller_sign_key = hkdf_sha512_32(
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
                controller_sign_key.zeroize();
                sig_data.extend_from_slice(client_uuid.as_bytes());
                sig_data.extend_from_slice(&client_pub);
                let client_sig = signing_key.sign(&sig_data);
                sig_data.zeroize();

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
                encrypt_key.zeroize();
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
                        seed.zeroize();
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
                seed.zeroize();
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
                require_tlv_state("Pair-Setup M6", &m6_tlv, 6)?;

                let srp = self.srp.as_ref().ok_or_else(|| {
                    CoreError::PairingFailed("missing SRP state in M6".to_string())
                })?;
                let session_k = srp.session_key().ok_or_else(|| {
                    CoreError::PairingFailed("SRP session key unavailable in M6".to_string())
                })?;
                let encrypt_key = Zeroizing::new(hkdf_sha512_32(
                    session_k,
                    b"Pair-Setup-Encrypt-Salt",
                    b"Pair-Setup-Encrypt-Info",
                )?);
                let accessory_sign_key = Zeroizing::new(hkdf_sha512_32(
                    session_k,
                    b"Pair-Setup-Accessory-Sign-Salt",
                    b"Pair-Setup-Accessory-Sign-Info",
                )?);

                let m6_enc = m6_tlv.get(&TLV_ENCRYPTED_DATA).ok_or_else(|| {
                    CoreError::PairingFailed(
                        "Pair-Setup M6 missing encrypted payload (0x05)".to_string(),
                    )
                })?;
                let aead = ChaCha20Poly1305::new(Key::from_slice(&*encrypt_key));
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

                let mut expected_sig_data = Zeroizing::new(Vec::with_capacity(
                    32 + accessory_id_bytes.len() + accessory_pub_bytes.len(),
                ));
                expected_sig_data.extend_from_slice(&*accessory_sign_key);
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
                    client_uuid: pending.client_uuid.clone(),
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

    fn mock_srp_server_b(
        pin: &str,
        salt: &[u8],
        b_bytes: &[u8],
    ) -> (FixedMontyForm<{ U3072::LIMBS }>, U3072, [u8; 384]) {
        let params = srp_monty_params();
        let g = FixedMontyForm::new(&srp_generator_g(), params);
        let k = FixedMontyForm::new(&srp_multiplier_k(), params);
        let ip_hash = Sha512::digest(format!("{SRP_USERNAME}:{pin}").as_bytes());
        let mut hx = Sha512::new();
        hx.update(salt);
        hx.update(ip_hash);
        let x = u3072_from_be_bytes(&hx.finalize()).expect("x");
        let v = g.pow_bounded_exp(&x, 512);
        let b = u3072_from_be_bytes(b_bytes).expect("b");
        let gb = g.pow_bounded_exp(&b, (b_bytes.len() as u32) * 8);
        let server_b = ((k * v) + gb).retrieve();
        (v, b, u3072_to_pad384(&server_b))
    }

    fn mock_srp_server_k(
        v: FixedMontyForm<{ U3072::LIMBS }>,
        b: &U3072,
        b_bits: u32,
        pad_a: &[u8],
        pad_b: &[u8; 384],
    ) -> [u8; 64] {
        let params = srp_monty_params();
        let mut hu = Sha512::new();
        hu.update(pad_a);
        hu.update(pad_b);
        let u = u3072_from_be_bytes(&hu.finalize()).expect("u");
        let a_monty = FixedMontyForm::new(&u3072_from_be_bytes(pad_a).expect("pad_a"), params);
        let vu = v.pow_bounded_exp(&u, 512);
        let s_srv = (a_monty * vu).pow_bounded_exp(b, b_bits).retrieve();
        let digest = Sha512::digest(u3072_to_pad384(&s_srv));
        let mut out = [0u8; 64];
        out.copy_from_slice(&digest);
        out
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

        let salt = [0x42u8; 16];
        let (v, b, pad_b) = mock_srp_server_b(TRANSIENT_PAIRING_PIN, &salt, &[0x55u8; 32]);

        let m2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::byte(TLV_STATE, 2),
            TlvItem::new(TLV_SALT, salt.to_vec()),
            TlvItem::new(TLV_PUBLIC_KEY, pad_b.to_vec()),
        ]));
        machine
            .handle_rx(10_000_000, &m2_http, &mut rng)
            .expect("M2");
        let m3_raw = machine.poll_tx().expect("M3");
        let m3_tlv = decode_tlv8(&extract_http_body(&m3_raw)).expect("m3 tlv");
        let pad_a = m3_tlv.get(&TLV_PUBLIC_KEY).expect("m3 public key");
        let client_m1 = m3_tlv.get(&TLV_PROOF).expect("m3 proof");

        let srv_k = mock_srp_server_k(v, &b, 256, pad_a, &pad_b);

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
        let salt = [0x12u8; 16];
        let (v, b, pad_b) = mock_srp_server_b(pin, &salt, &[0x44u8; 32]);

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

        let srv_k = mock_srp_server_k(v, &b, 256, pad_a, &pad_b);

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

        let salt = [0x22u8; 16];
        let (v, b, pad_b) = mock_srp_server_b(pin, &salt, &[0x66u8; 32]);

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

        let srv_k = mock_srp_server_k(v, &b, 256, pad_a, &pad_b);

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
        let salt = [0x22u8; 16];
        let (v, b, pad_b) = mock_srp_server_b(pin, &salt, &[0x66u8; 32]);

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

        let srv_k = mock_srp_server_k(v, &b, 256, pad_a, &pad_b);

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

    #[test]
    fn test_srp_bounds_empty_tlv_error_strict_tlv_state_and_redacted_debug() {
        // 1. SRP rejects empty/oversized salt, empty/oversized B, B == 0, and B >= N.
        let mut srp = SrpClient::with_private_key("4829", &[0x21u8; 32]).expect("srp");
        let valid_b = [0x01u8; 384];
        assert!(matches!(
            srp.step(&[], &valid_b),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(
            srp.step(&[0x11u8; 65], &valid_b),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(
            srp.step(&[0x11u8; 16], &[]),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(
            srp.step(&[0x11u8; 16], &[0x01u8; 385]),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(
            srp.step(&[0x11u8; 16], &[0u8; 384]),
            Err(CoreError::PairingFailed(_))
        ));
        assert!(matches!(
            srp.step(&[0x11u8; 16], &RFC5054_3072_PRIME_BYTES),
            Err(CoreError::PairingFailed(_))
        ));
        let n_plus_one = u3072_to_pad384(&srp_modulus_n().wrapping_add(&U3072::ONE));
        assert!(matches!(
            srp.step(&[0x11u8; 16], &n_plus_one),
            Err(CoreError::PairingFailed(_))
        ));

        // 2. check_tlv_error rejects empty TLV_ERROR (0x07 0x00) and multi-byte TLV_ERROR.
        let mut empty_err = BTreeMap::new();
        empty_err.insert(TLV_ERROR, Vec::new());
        assert!(matches!(
            check_tlv_error("M2", &empty_err),
            Err(CoreError::PairingFailed(_))
        ));
        let mut two_byte_err = BTreeMap::new();
        two_byte_err.insert(TLV_ERROR, vec![0x02, 0x00]);
        assert!(matches!(
            check_tlv_error("M2", &two_byte_err),
            Err(CoreError::PairingFailed(_))
        ));

        // 3. PairSetupMachine & require_tlv_state enforce exact 1-byte TLV_STATE in M2/M4/M6.
        for expected in [2u8, 4, 6] {
            let empty_map = BTreeMap::new();
            assert!(matches!(
                require_tlv_state("stage", &empty_map, expected),
                Err(CoreError::PairingFailed(_))
            ));
            let wrong_map = BTreeMap::from([(TLV_STATE, vec![expected + 1])]);
            assert!(matches!(
                require_tlv_state("stage", &wrong_map, expected),
                Err(CoreError::PairingFailed(_))
            ));
            let multi_map = BTreeMap::from([(TLV_STATE, vec![expected, 0])]);
            assert!(matches!(
                require_tlv_state("stage", &multi_map, expected),
                Err(CoreError::PairingFailed(_))
            ));
            let ok_map = BTreeMap::from([(TLV_STATE, vec![expected])]);
            require_tlv_state("stage", &ok_map, expected).expect("exact 1-byte TLV_STATE ok");
        }
        let mut rng = DeterministicRng::new(0xAAAA_BBBB_CCCC_DDDD);
        let mut m2_bad =
            PairSetupMachine::new("192.0.2.10:7000", PairSetupMode::TransientPin3939, false, 0);
        m2_bad.start(0, &mut rng).expect("start");
        let _ = m2_bad.poll_tx();
        let bad_m2_http = http_tlv_ok(&encode_tlv8(&[
            TlvItem::new(TLV_STATE, vec![2, 0]),
            TlvItem::new(TLV_SALT, vec![0x11; 16]),
            TlvItem::new(TLV_PUBLIC_KEY, vec![0x22; 384]),
        ]));
        assert!(matches!(
            m2_bad.handle_rx(1_000, &bad_m2_http, &mut rng),
            Err(CoreError::PairingFailed(_))
        ));

        // 4. Redacted Debug across DeviceCredential, SrpClient, PendingM5Identity,
        //    PairSetupMode, PairSetupMachineOutcome.
        let cred = DeviceCredential {
            device_id: "02:AA:BB:CC:DD:EE".to_string(),
            device_name: "Test TV".to_string(),
            client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            client_ltsk_hex: "deadbeef".repeat(8),
            client_ltpk_hex: "aa".repeat(32),
            device_ltpk_hex: "bb".repeat(32),
            paired_at_unix: 1,
        };
        let cred_dbg = format!("{cred:?}");
        assert!(cred_dbg.contains("[REDACTED]"));
        assert!(!cred_dbg.contains("deadbeef"));

        let srp_dbg = format!("{srp:?}");
        assert!(srp_dbg.contains("[REDACTED]"));
        assert!(!srp_dbg.contains("4829"));

        let pending = PendingM5Identity {
            seed: [0xD4; 32],
            client_pub: [0x01; 32],
            client_uuid: "uuid".to_string(),
        };
        let pending_dbg = format!("{pending:?}");
        assert!(pending_dbg.contains("[REDACTED]"));
        assert!(!pending_dbg.contains("212")); // 0xD4

        let mode_dbg = format!("{:?}", PairSetupMode::ExplicitPin("7391".to_string()));
        assert!(mode_dbg.contains("[REDACTED]"));
        assert!(!mode_dbg.contains("7391"));

        let transient_dbg = format!(
            "{:?}",
            PairSetupMachineOutcome::Transient {
                shared_secret: vec![0xE5; 64],
                write_key: [0xF6; 32],
                read_key: [0xC7; 32],
                trailing_rx_bytes: Vec::new(),
            }
        );
        assert!(transient_dbg.contains("[REDACTED]"));
        assert!(!transient_dbg.contains("229")); // 0xE5
        assert!(!transient_dbg.contains("246")); // 0xF6
    }

    #[test]
    fn test_read_http_response_exact_enforces_deadline_prefix_and_incremental_body() {
        use std::io::Cursor;

        // 1. Rejects non-HTTP/RTSP protocol prefix
        let mut garbage = Cursor::new(b"GARBAGE 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec());
        assert!(matches!(
            read_http_response_exact(&mut garbage),
            Err(CoreError::ProtocolParse(_))
        ));

        // 2. Rejects truncated huge Content-Length without eager 4 MiB allocation
        let mut truncated =
            Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 4194304\r\n\r\nshort".to_vec());
        assert!(matches!(
            read_http_response_exact(&mut truncated),
            Err(CoreError::Network(_))
        ));

        // 3. Total Instant deadline aborts Slowloris 1-byte trickle
        struct SlowlorisReader {
            data: Vec<u8>,
            pos: usize,
        }
        impl Read for SlowlorisReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(8));
                if self.pos >= self.data.len() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }
        let mut slow = SlowlorisReader {
            data: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            pos: 0,
        };
        let err = read_http_response_exact_with_timeout(&mut slow, Duration::from_millis(25))
            .expect_err("slowloris trickle must hit total deadline");
        assert!(err.to_string().contains("deadline"));
    }

    #[cfg(unix)]
    #[test]
    fn test_credential_vault_creates_0700_parent_dir_and_uses_exclusive_tmp() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "throwbeam-vault-0700-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let nested_dir = base.join("throwbeam");
        let vault_path = nested_dir.join("credentials.json");

        let vault = CredentialVault::default();
        vault.save(&vault_path).expect("save in fresh nested dir");

        let dir_mode = fs::metadata(&nested_dir)
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "newly created vault parent dir must be 0o700"
        );

        let file_mode = fs::metadata(&vault_path)
            .expect("file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "vault file must be 0o600");

        fs::remove_dir_all(&base).expect("clean up nested test dir");
    }

    #[test]
    fn test_credential_vault_hardening_limits_symlinks_modes_remove_and_no_cwd_fallback() {
        let base = std::env::temp_dir().join(format!(
            "throwbeam-vault-hardening-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&base).expect("create temp test dir");

        // 1. Empty path fails closed (never reads/writes CWD `.throwbeam-credentials.json`).
        assert!(matches!(
            CredentialVault::load(Path::new("")),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            CredentialVault::default().save(Path::new("")),
            Err(CoreError::InvalidArgument(_))
        ));

        // 2. Oversized (> 256 KiB) vault file is rejected before JSON parsing.
        let huge_path = base.join("huge.json");
        fs::write(&huge_path, vec![b' '; MAX_CREDENTIAL_VAULT_BYTES + 1]).expect("write huge");
        assert!(matches!(
            CredentialVault::load(&huge_path),
            Err(CoreError::InvalidArgument(_))
        ));

        // 3. Symlink rejection on both load() and save(), plus loose mode detection & tightening.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};

            let target_path = base.join("real.json");
            let mut vault = CredentialVault::default();
            vault.put(
                DeviceCredential {
                    device_id: "02:11:22:33:44:55".to_string(),
                    device_name: "Bedroom TV".to_string(),
                    client_uuid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string(),
                    client_ltsk_hex: "aa".repeat(32),
                    client_ltpk_hex: "bb".repeat(32),
                    device_ltpk_hex: "cc".repeat(32),
                    paired_at_unix: 1_760_000_000,
                },
                Some("192.168.1.50:7000"),
            );
            vault.save(&target_path).expect("save real vault");

            let link_path = base.join("link.json");
            symlink(&target_path, &link_path).expect("create symlink");
            assert!(matches!(
                CredentialVault::load(&link_path),
                Err(CoreError::InvalidArgument(_))
            ));
            assert!(matches!(
                vault.save(&link_path),
                Err(CoreError::InvalidArgument(_))
            ));
            assert!(matches!(
                CredentialVault::has_loose_permissions(&link_path),
                Err(CoreError::InvalidArgument(_))
            ));

            // Widen mode to 0o644 -> has_loose_permissions() detects it and load() tightens back to 0o600.
            fs::set_permissions(&target_path, fs::Permissions::from_mode(0o644))
                .expect("widen to 0644");
            assert!(CredentialVault::has_loose_permissions(&target_path).expect("check loose mode"));
            let loaded = CredentialVault::load(&target_path).expect("load and tighten");
            assert!(!CredentialVault::has_loose_permissions(&target_path).expect("recheck"));
            assert_eq!(
                fs::metadata(&target_path)
                    .expect("meta")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );

            // 4. remove_device removes both canonical MAC entry and ip:port alias entry!
            let mut mutable = loaded;
            assert!(mutable.get("02:11:22:33:44:55").is_some());
            assert!(mutable.get("192.168.1.50:7000").is_some());
            assert!(mutable.remove_device("192.168.1.50:7000"));
            assert!(mutable.is_empty());
            assert!(!mutable.remove_device("02:11:22:33:44:55"));
        }

        fs::remove_dir_all(&base).expect("clean up hardening test dir");
    }

    #[test]
    fn test_srp_constant_time_proof_and_known_homekit_vector() {
        let pin = "3939";
        let salt = [0xABu8; 16];
        let priv_a = [0x37u8; 32];
        let priv_b = [0x73u8; 32];
        let (v, b, pad_b) = mock_srp_server_b(pin, &salt, &priv_b);

        let mut client = SrpClient::with_private_key(pin, &priv_a).expect("srp client");
        let pad_a = client.public_key_a();
        let m1 = client.step(&salt, &pad_b).expect("step");
        let srv_k = mock_srp_server_k(v, &b, 256, &pad_a, &pad_b);
        assert_eq!(client.session_key().expect("session key"), &srv_k);

        let mut hm2 = Sha512::new();
        hm2.update(pad_a);
        hm2.update(m1);
        hm2.update(srv_k);
        let mut expected_m2 = [0u8; 64];
        expected_m2.copy_from_slice(&hm2.finalize());
        assert!(client.verify_server_proof(&expected_m2));
        assert!(!client.verify_server_proof(&expected_m2[..63]));
        let mut flipped = expected_m2;
        flipped[63] ^= 0x01;
        assert!(!client.verify_server_proof(&flipped));
    }
}
