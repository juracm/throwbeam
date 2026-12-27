// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Persistent user settings for ThrowBeam (`${XDG_CONFIG_HOME:-$HOME/.config}/throwbeam/settings.json`).
//!
//! All reads and writes enforce strict local filesystem security invariants:
//! - Fail-closed XDG path resolution: requires an absolute `XDG_CONFIG_HOME` or `HOME` path and
//!   never falls back to the current working directory or `/tmp`.
//! - Bounded reads (`<= 64 KiB`) with symlink and non-regular-file rejection (`O_NOFOLLOW`).
//! - Atomic `0600` persistence (`O_CREAT | O_EXCL` temporary file with `getrandom` nonce + `sync_all`
//!   + `rename`) inside a `0700` `throwbeam/` directory.
//! - Forward/backward-compatible deserialization where every field has a sensible default and
//!   unknown future keys are ignored cleanly.

use std::env;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Deserializer, Serialize};
use throwbeam_core::{encode_hex, CoreError, StreamQualityPreset};

/// Settings file name inside `${XDG_CONFIG_HOME:-$HOME/.config}/throwbeam/`.
pub const SETTINGS_FILENAME: &str = "settings.json";

/// Maximum settings file size accepted on read (64 KiB).
pub const MAX_SETTINGS_FILE_BYTES: usize = 64 * 1024;

const THROWBEAM_CONFIG_DIR_NAME: &str = "throwbeam";
const MAX_LANGUAGE_TAG_CHARS: usize = 32;

static SETTINGS_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const fn default_true() -> bool {
    true
}

fn deserialize_optional_quality_preset<'de, D>(
    deserializer: D,
) -> Result<Option<StreamQualityPreset>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed {
        "Auto" => return Ok(Some(StreamQualityPreset::Auto)),
        "FullHd60" => return Ok(Some(StreamQualityPreset::FullHd60)),
        "FullHd30" => return Ok(Some(StreamQualityPreset::FullHd30)),
        "Hd60" => return Ok(Some(StreamQualityPreset::Hd60)),
        _ => {}
    }
    StreamQualityPreset::from_str(trimmed)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

fn deserialize_optional_language<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(normalize_language_tag(raw.as_deref()))
}

fn normalize_language_tag(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(MAX_LANGUAGE_TAG_CHARS)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Persistent user preferences stored in `${XDG_CONFIG_HOME:-$HOME/.config}/throwbeam/settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSettings {
    /// Preferred default streaming quality preset (`None` = follow runtime default / `Auto`).
    #[serde(default, deserialize_with = "deserialize_optional_quality_preset")]
    pub default_quality: Option<StreamQualityPreset>,
    /// Optional UI language override (e.g. `"en"`, `"es"`, `"fr"`, `"de"`, `"pt"`, `"it"`, `"zh"`, `"ja"`).
    #[serde(default, deserialize_with = "deserialize_optional_language")]
    pub language: Option<String>,
    /// Block silent fallback to transient PIN `3939` sessions; require verified Ed25519 pairing.
    #[serde(default)]
    pub require_verified_pairing: bool,
    /// Automatically stop video mirroring when the desktop lock screen activates or session ends.
    #[serde(default = "default_true")]
    pub stop_mirror_on_screen_lock: bool,
    /// Acquire `org.freedesktop.portal.Inhibit` (`IDLE | SUSPEND`) while video casting is active.
    #[serde(default = "default_true")]
    pub inhibit_sleep_while_casting: bool,
    /// Share sanitized MPRIS "Now Playing" metadata & local cover art during Audio-Only casting.
    #[serde(default = "default_true")]
    pub share_now_playing: bool,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            default_quality: None,
            language: None,
            require_verified_pairing: false,
            stop_mirror_on_screen_lock: true,
            inhibit_sleep_while_casting: true,
            share_now_playing: true,
        }
    }
}

impl UserSettings {
    /// Resolves the canonical user settings path:
    /// `${XDG_CONFIG_HOME:-$HOME/.config}/throwbeam/settings.json`.
    ///
    /// Fails closed if neither `XDG_CONFIG_HOME` nor `HOME` is set to an absolute path.
    pub fn default_path() -> Result<PathBuf, CoreError> {
        default_settings_path()
    }

    /// Loads settings from `path`, returning [`UserSettings::default()`] if the file does not exist.
    ///
    /// Rejects symlinks, non-regular files, files larger than `64 KiB`, and malformed JSON.
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        UserSettingsStore::with_path(path).load()
    }

    /// Loads settings from the default XDG path (or returns [`UserSettings::default()`] if absent).
    pub fn load_default() -> Result<Self, CoreError> {
        UserSettingsStore::default_store()?.load()
    }

    /// Loads settings from the default XDG path, falling back to [`UserSettings::default()`] on
    /// missing environment paths or unreadable/corrupt files.
    pub fn load_default_or_default() -> Self {
        Self::load_default().unwrap_or_default()
    }

    /// Atomically persists settings to `path` with `0600` file permissions and a `0700`
    /// `throwbeam/` parent directory.
    pub fn save(&self, path: &Path) -> Result<(), CoreError> {
        UserSettingsStore::with_path(path).save(self)
    }

    /// Atomically persists settings to the default XDG path.
    pub fn save_default(&self) -> Result<(), CoreError> {
        UserSettingsStore::default_store()?.save(self)
    }

    /// Returns a copy with normalized fields (e.g., blank language tags collapsed to `None`).
    #[must_use]
    pub fn normalized(&self) -> Self {
        let mut copy = self.clone();
        copy.language = normalize_language_tag(copy.language.as_deref());
        copy
    }
}

/// Resolves the user settings path `${XDG_CONFIG_HOME:-$HOME/.config}/throwbeam/settings.json`.
///
/// Honors `XDG_CONFIG_HOME` only when non-empty and absolute, falling back to `$HOME/.config`
/// only when `HOME` is non-empty and absolute. Fails closed with [`CoreError::InvalidArgument`]
/// otherwise (never falls back to CWD or `/tmp`).
pub fn default_settings_path() -> Result<PathBuf, CoreError> {
    let xdg_config_home = env::var_os("XDG_CONFIG_HOME");
    let home = env::var_os("HOME");
    resolve_settings_path(xdg_config_home.as_deref(), home.as_deref())
}

fn resolve_settings_path(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, CoreError> {
    if let Some(cfg) = xdg_config_home.filter(|s| !s.is_empty()) {
        let path = Path::new(cfg);
        if path.is_absolute() {
            return Ok(path.join(THROWBEAM_CONFIG_DIR_NAME).join(SETTINGS_FILENAME));
        }
    }
    if let Some(home_dir) = home.filter(|s| !s.is_empty()) {
        let path = Path::new(home_dir);
        if path.is_absolute() {
            return Ok(path
                .join(".config")
                .join(THROWBEAM_CONFIG_DIR_NAME)
                .join(SETTINGS_FILENAME));
        }
    }
    Err(CoreError::InvalidArgument(
        "cannot determine ThrowBeam settings directory: neither XDG_CONFIG_HOME nor HOME is set to an absolute path"
            .to_string(),
    ))
}

/// Hardened persistent store for [`UserSettings`].
#[derive(Debug, Clone)]
pub struct UserSettingsStore {
    path: PathBuf,
}

impl UserSettingsStore {
    /// Constructs a store targeting `${XDG_CONFIG_HOME:-$HOME/.config}/throwbeam/settings.json`.
    pub fn default_store() -> Result<Self, CoreError> {
        default_settings_path().map(|path| Self { path })
    }

    /// Constructs a store at an explicit path (useful for deterministic unit tests).
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the filesystem path managed by this store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads [`UserSettings`] from disk, returning [`UserSettings::default()`] when the file does
    /// not yet exist.
    pub fn load(&self) -> Result<UserSettings, CoreError> {
        let meta = match fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(UserSettings::default()),
            Err(e) => {
                return Err(CoreError::InvalidArgument(format!(
                    "failed to stat settings file '{}': {e}",
                    self.path.display()
                )));
            }
        };

        if meta.file_type().is_symlink() {
            return Err(CoreError::InvalidArgument(format!(
                "refusing to read settings symlink '{}'",
                self.path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(CoreError::InvalidArgument(format!(
                "refusing to read non-regular settings file '{}'",
                self.path.display()
            )));
        }
        if meta.len() > MAX_SETTINGS_FILE_BYTES as u64 {
            return Err(CoreError::InvalidArgument(format!(
                "settings file '{}' exceeds maximum size of {MAX_SETTINGS_FILE_BYTES} bytes",
                self.path.display()
            )));
        }

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path)
            .map_err(|e| {
                CoreError::InvalidArgument(format!(
                    "failed to open settings file '{}': {e}",
                    self.path.display()
                ))
            })?;

        let fd_meta = file.metadata().map_err(|e| {
            CoreError::InvalidArgument(format!(
                "failed to inspect opened settings file '{}': {e}",
                self.path.display()
            ))
        })?;
        if !fd_meta.file_type().is_file() {
            return Err(CoreError::InvalidArgument(format!(
                "refusing to read non-regular settings file '{}'",
                self.path.display()
            )));
        }

        let mut buf = Vec::new();
        let limit = (MAX_SETTINGS_FILE_BYTES as u64).saturating_add(1);
        file.take(limit).read_to_end(&mut buf).map_err(|e| {
            CoreError::InvalidArgument(format!(
                "failed to read settings file '{}': {e}",
                self.path.display()
            ))
        })?;

        if buf.len() > MAX_SETTINGS_FILE_BYTES {
            return Err(CoreError::InvalidArgument(format!(
                "settings file '{}' exceeds maximum size of {MAX_SETTINGS_FILE_BYTES} bytes",
                self.path.display()
            )));
        }

        let raw = String::from_utf8(buf).map_err(|e| {
            CoreError::ProtocolParse(format!(
                "settings file '{}' is not valid UTF-8: {e}",
                self.path.display()
            ))
        })?;

        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let parsed: UserSettings = serde_json::from_str(stripped).map_err(|e| {
            CoreError::ProtocolParse(format!(
                "invalid settings JSON '{}': {e}",
                self.path.display()
            ))
        })?;
        Ok(parsed.normalized())
    }

    /// Loads settings from disk, falling back to [`UserSettings::default()`] on any error.
    pub fn load_or_default(&self) -> UserSettings {
        self.load().unwrap_or_default()
    }

    /// Atomically saves `settings` with `0600` permissions using an `O_CREAT | O_EXCL` temporary
    /// file with a cryptographic random nonce and `fs::rename`.
    pub fn save(&self, settings: &UserSettings) -> Result<(), CoreError> {
        let normalized = settings.normalized();
        let mut json = serde_json::to_string_pretty(&normalized).map_err(|e| {
            CoreError::ProtocolParse(format!("failed to serialize user settings: {e}"))
        })?;
        json.push('\n');

        if json.len() > MAX_SETTINGS_FILE_BYTES {
            return Err(CoreError::InvalidArgument(format!(
                "serialized settings exceed maximum size of {MAX_SETTINGS_FILE_BYTES} bytes"
            )));
        }

        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(parent_meta) = fs::symlink_metadata(parent) {
                if parent_meta.file_type().is_symlink() {
                    return Err(CoreError::InvalidArgument(format!(
                        "refusing to write settings into symlink directory '{}'",
                        parent.display()
                    )));
                }
            }
            let parent_existed = parent.exists();
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| {
                    CoreError::InvalidArgument(format!(
                        "failed to create settings directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            if !parent_existed || parent.file_name() == Some(OsStr::new(THROWBEAM_CONFIG_DIR_NAME))
            {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    CoreError::InvalidArgument(format!(
                        "failed to enforce 0700 permissions on settings directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        if let Ok(dest_meta) = fs::symlink_metadata(&self.path) {
            if dest_meta.file_type().is_symlink() {
                return Err(CoreError::InvalidArgument(format!(
                    "refusing to overwrite settings symlink '{}'",
                    self.path.display()
                )));
            }
            if !dest_meta.file_type().is_file() {
                return Err(CoreError::InvalidArgument(format!(
                    "refusing to overwrite non-regular settings path '{}'",
                    self.path.display()
                )));
            }
        }

        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                CoreError::InvalidArgument(format!(
                    "settings path '{}' has no valid UTF-8 file name",
                    self.path.display()
                ))
            })?;

        let pid = std::process::id();
        let mut created: Option<(PathBuf, fs::File)> = None;
        for _ in 0..16 {
            let seq = SETTINGS_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut nonce = [0u8; 8];
            getrandom::getrandom(&mut nonce).map_err(|e| {
                CoreError::InvalidArgument(format!(
                    "failed to generate random nonce for settings temp file: {e}"
                ))
            })?;
            let tmp_name = format!(".{base_name}.{pid}.{seq}.{}.tmp", encode_hex(&nonce));
            let candidate = self.path.with_file_name(tmp_name);
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&candidate)
            {
                Ok(file) => {
                    created = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(CoreError::InvalidArgument(format!(
                        "failed to create temporary settings file '{}': {e}",
                        candidate.display()
                    )));
                }
            }
        }

        let (tmp_path, mut file) = created.ok_or_else(|| {
            CoreError::InvalidArgument(
                "failed to allocate unique temporary file for settings write".to_string(),
            )
        })?;

        let write_res = (|| -> std::io::Result<()> {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();

        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::InvalidArgument(format!(
                "failed to persist settings file '{}': {e}",
                self.path.display()
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "throwbeam_settings_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    #[test]
    fn test_resolve_settings_path_requires_absolute_xdg_or_home_never_cwd_or_tmp() {
        assert_eq!(
            resolve_settings_path(
                Some(OsStr::new("/etc/custom-xdg")),
                Some(OsStr::new("/home/alice"))
            )
            .expect("xdg absolute"),
            PathBuf::from("/etc/custom-xdg/throwbeam/settings.json")
        );
        assert_eq!(
            resolve_settings_path(
                Some(OsStr::new("relative/cfg")),
                Some(OsStr::new("/home/alice"))
            )
            .expect("fallback to absolute HOME when XDG is relative"),
            PathBuf::from("/home/alice/.config/throwbeam/settings.json")
        );
        assert_eq!(
            resolve_settings_path(None, Some(OsStr::new("/home/alice"))).expect("home absolute"),
            PathBuf::from("/home/alice/.config/throwbeam/settings.json")
        );

        // Must fail closed when neither variable is absolute.
        assert!(resolve_settings_path(None, None).is_err());
        assert!(resolve_settings_path(Some(OsStr::new("")), Some(OsStr::new(""))).is_err());
        assert!(resolve_settings_path(
            Some(OsStr::new("./cfg")),
            Some(OsStr::new("relative_home"))
        )
        .is_err());
    }

    #[test]
    fn test_settings_atomic_save_load_permissions_and_roundtrip() {
        let root = temp_dir("roundtrip");
        let path = root.join("throwbeam").join("settings.json");
        let store = UserSettingsStore::with_path(&path);

        // Missing file yields defaults cleanly.
        let initial = store.load().expect("load missing");
        assert_eq!(initial, UserSettings::default());
        assert!(!initial.require_verified_pairing);
        assert!(initial.stop_mirror_on_screen_lock);
        assert!(initial.inhibit_sleep_while_casting);
        assert!(initial.share_now_playing);

        let custom = UserSettings {
            default_quality: Some(StreamQualityPreset::FullHd30),
            language: Some("es".to_string()),
            require_verified_pairing: true,
            stop_mirror_on_screen_lock: false,
            inhibit_sleep_while_casting: true,
            share_now_playing: false,
        };
        store.save(&custom).expect("save custom settings");

        let file_meta = fs::symlink_metadata(&path).expect("settings file metadata");
        assert_eq!(file_meta.permissions().mode() & 0o777, 0o600);
        let dir_meta = fs::symlink_metadata(path.parent().expect("parent")).expect("dir meta");
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);

        let reloaded = store.load().expect("reload custom settings");
        assert_eq!(reloaded, custom);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_settings_forward_and_backward_compat_deserialization() {
        // Empty JSON object gets all v0.3.0 defaults (including `true` safety/comfort defaults).
        let empty: UserSettings = serde_json::from_str("{}").expect("empty object");
        assert_eq!(empty, UserSettings::default());

        // Partial JSON with unknown future keys and slug quality string parses cleanly.
        let partial_json = r#"{
            "default_quality": "1080p60",
            "language": "  ja ",
            "require_verified_pairing": true,
            "future_v04_multiroom_enabled": true,
            "future_nested": { "a": [1, 2, 3] }
        }"#;
        let parsed: UserSettings = serde_json::from_str(partial_json).expect("partial json");
        assert_eq!(parsed.default_quality, Some(StreamQualityPreset::FullHd60));
        assert_eq!(parsed.language.as_deref(), Some("ja"));
        assert!(parsed.require_verified_pairing);
        assert!(parsed.stop_mirror_on_screen_lock);
        assert!(parsed.inhibit_sleep_while_casting);
        assert!(parsed.share_now_playing);

        // Blank language normalizes to None.
        let blank_lang: UserSettings =
            serde_json::from_str(r#"{"language": "   ", "default_quality": "720p60"}"#)
                .expect("blank lang");
        assert_eq!(blank_lang.language, None);
        assert_eq!(blank_lang.default_quality, Some(StreamQualityPreset::Hd60));
    }

    #[test]
    fn test_settings_rejects_symlinks_and_oversized_files() {
        let root = temp_dir("security");
        let real_target = root.join("real.json");
        fs::write(&real_target, "{}").expect("write target");
        let link_path = root.join("settings.json");
        symlink(&real_target, &link_path).expect("create symlink");

        let link_store = UserSettingsStore::with_path(&link_path);
        assert!(link_store.load().is_err(), "load must reject symlink");
        assert!(
            link_store.save(&UserSettings::default()).is_err(),
            "save must reject symlink destination"
        );

        // Oversized (> 64 KiB) file must be rejected.
        let big_path = root.join("big_settings.json");
        let mut big_content = String::from("{\"language\":\"en\",\"pad\":\"");
        big_content.push_str(&"a".repeat(MAX_SETTINGS_FILE_BYTES + 128));
        big_content.push_str("\"}");
        fs::write(&big_path, big_content).expect("write oversized file");
        let big_store = UserSettingsStore::with_path(&big_path);
        assert!(
            big_store.load().is_err(),
            "load must reject files exceeding 64 KiB"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
