// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Cross-packaging Linux **Start at Login in Background** backend.
//!
//! Automatically selects the appropriate Linux autostart mechanism for the current packaging
//! environment:
//!
//! - **Native packages (`.deb`, `.rpm`, AppImage, source builds):** manages a freedesktop
//!   Desktop Entry (`com.throwbeam.ThrowBeam.desktop`) under
//!   `${XDG_CONFIG_HOME:-$HOME/.config}/autostart/` using atomic temp-file writes (`0644`)
//!   and spec-compliant `Exec` escaping.
//! - **Flatpak sandboxes (`/.flatpak-info` present):** delegates background and login
//!   autostart permission requests to `org.freedesktop.portal.Background` via `ashpd` and
//!   persists the effective state atomically (`0600`) to
//!   `${XDG_STATE_HOME:-$HOME/.local/state}/throwbeam/autostart.json`.

use std::env;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ashpd::desktop::background::Background;
use ashpd::desktop::ResponseError;
use ashpd::{Error as AshpdError, PortalError};
use serde::{Deserialize, Serialize};

/// Freedesktop autostart desktop entry file name for ThrowBeam.
pub const AUTOSTART_DESKTOP_FILENAME: &str = "com.throwbeam.ThrowBeam.desktop";

const FLATPAK_INFO_PATH: &str = "/.flatpak-info";
const SYSTEM_GUI_EXECUTABLE: &str = "/usr/bin/throwbeam-gui";
const FLATPAK_STATE_DIR_NAME: &str = "throwbeam";
const FLATPAK_STATE_FILE_NAME: &str = "autostart.json";
const FLATPAK_BACKGROUND_REASON: &str =
    "Keep ThrowBeam available in your top bar for quick wireless casting";
const MAX_STATE_FILE_BYTES: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 32;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Mechanism used to register ThrowBeam for automatic background start at login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutostartBackend {
    /// Native Linux packaging: freedesktop XDG Autostart `.desktop` entry.
    XdgDesktopFile,
    /// Flatpak sandbox: `org.freedesktop.portal.Background` D-Bus portal.
    FlatpakPortal,
}

/// Current login-autostart state and the active platform backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartState {
    /// Whether ThrowBeam is currently configured to launch in the background at login.
    pub enabled: bool,
    /// Platform backend responsible for persisting and enforcing autostart.
    pub backend: AutostartBackend,
}

/// Returns `true` when running inside a Flatpak sandbox (`/.flatpak-info` exists).
pub fn is_flatpak_sandbox() -> bool {
    is_flatpak_sandbox_at(Path::new(FLATPAK_INFO_PATH))
}

/// Testable helper that checks whether a Flatpak marker file exists at `path`.
pub fn is_flatpak_sandbox_at(path: &Path) -> bool {
    path.exists()
}

/// Resolves the XDG Autostart `.desktop` path for the current user:
/// `${XDG_CONFIG_HOME:-$HOME/.config}/autostart/com.throwbeam.ThrowBeam.desktop`.
///
/// Per the XDG Base Directory Specification, `XDG_CONFIG_HOME` is honored only when it is
/// set to a non-empty absolute path; otherwise `$HOME/.config` is used.
pub fn autostart_desktop_path() -> Result<PathBuf, String> {
    let xdg_config_home = env::var_os("XDG_CONFIG_HOME");
    let home = env::var_os("HOME");
    resolve_autostart_desktop_path(xdg_config_home.as_deref(), home.as_deref())
}

fn resolve_autostart_desktop_path(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, String> {
    if let Some(cfg) = xdg_config_home.filter(|s| !s.is_empty()) {
        let path = Path::new(cfg);
        if path.is_absolute() {
            return Ok(path.join("autostart").join(AUTOSTART_DESKTOP_FILENAME));
        }
    }
    if let Some(home_dir) = home.filter(|s| !s.is_empty()) {
        let path = Path::new(home_dir);
        if path.is_absolute() {
            return Ok(path
                .join(".config")
                .join("autostart")
                .join(AUTOSTART_DESKTOP_FILENAME));
        }
    }
    Err(
        "cannot determine XDG autostart directory: neither XDG_CONFIG_HOME nor HOME is set to an absolute path"
            .to_string(),
    )
}

/// Resolves the Flatpak autostart state persistence path:
/// `${XDG_STATE_HOME:-$HOME/.local/state}/throwbeam/autostart.json`.
pub fn flatpak_autostart_state_path() -> Result<PathBuf, String> {
    let xdg_state_home = env::var_os("XDG_STATE_HOME");
    let home = env::var_os("HOME");
    resolve_flatpak_state_path(xdg_state_home.as_deref(), home.as_deref())
}

fn resolve_flatpak_state_path(
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf, String> {
    if let Some(state_home) = xdg_state_home.filter(|s| !s.is_empty()) {
        let path = Path::new(state_home);
        if path.is_absolute() {
            return Ok(path
                .join(FLATPAK_STATE_DIR_NAME)
                .join(FLATPAK_STATE_FILE_NAME));
        }
    }
    if let Some(home_dir) = home.filter(|s| !s.is_empty()) {
        let path = Path::new(home_dir);
        if path.is_absolute() {
            return Ok(path
                .join(".local")
                .join("state")
                .join(FLATPAK_STATE_DIR_NAME)
                .join(FLATPAK_STATE_FILE_NAME));
        }
    }
    Err(
        "cannot determine ThrowBeam state directory: neither XDG_STATE_HOME nor HOME is set to an absolute path"
            .to_string(),
    )
}

/// Reads the current login-autostart state for the detected packaging environment.
///
/// - On native Linux hosts (`AutostartBackend::XdgDesktopFile`), returns `enabled: true`
///   only when `autostart_desktop_path()` exists and its `[Desktop Entry]` section does not
///   contain `Hidden=true` or `X-GNOME-Autostart-enabled=false` (case-insensitive trimmed
///   value check).
/// - Inside a Flatpak sandbox (`AutostartBackend::FlatpakPortal`), reads the locally
///   persisted `${XDG_STATE_HOME:-$HOME/.local/state}/throwbeam/autostart.json` file,
///   defaulting to `enabled: false` when absent or unreadable.
pub fn read_autostart_state() -> AutostartState {
    if is_flatpak_sandbox() {
        let enabled = flatpak_autostart_state_path()
            .ok()
            .map(|path| read_flatpak_autostart_state_at(&path))
            .unwrap_or(false);
        AutostartState {
            enabled,
            backend: AutostartBackend::FlatpakPortal,
        }
    } else {
        let enabled = autostart_desktop_path()
            .ok()
            .map(|path| read_xdg_autostart_at(&path))
            .unwrap_or(false);
        AutostartState {
            enabled,
            backend: AutostartBackend::XdgDesktopFile,
        }
    }
}

/// Enables or disables starting ThrowBeam in the background at login.
///
/// - **Native host (`AutostartBackend::XdgDesktopFile`):** atomically writes (`0644`) or
///   removes `${XDG_CONFIG_HOME:-$HOME/.config}/autostart/com.throwbeam.ThrowBeam.desktop`.
/// - **Flatpak sandbox (`AutostartBackend::FlatpakPortal`):** requests background/autostart
///   permission via `org.freedesktop.portal.Background` and atomically persists (`0600`)
///   the effective state to `${XDG_STATE_HOME:-$HOME/.local/state}/throwbeam/autostart.json`.
pub async fn set_autostart_enabled(enabled: bool) -> Result<AutostartState, String> {
    if is_flatpak_sandbox() {
        let response = Background::request()
            .reason(FLATPAK_BACKGROUND_REASON)
            .auto_start(enabled)
            .command(["throwbeam-gui", "--background"])
            .dbus_activatable(false)
            .send()
            .await
            .map_err(|err| format_background_portal_error(&err))?
            .response()
            .map_err(|err| format_background_portal_error(&err))?;

        let effective = enabled && response.auto_start();
        let state_path = flatpak_autostart_state_path()?;
        write_flatpak_autostart_state_at(&state_path, effective)?;
        Ok(AutostartState {
            enabled: effective,
            backend: AutostartBackend::FlatpakPortal,
        })
    } else {
        let desktop_path = autostart_desktop_path()?;
        if enabled {
            let exe = resolve_autostart_executable()?;
            write_xdg_autostart_at(&desktop_path, &exe)?;
        } else {
            remove_xdg_autostart_at(&desktop_path)?;
        }
        Ok(AutostartState {
            enabled,
            backend: AutostartBackend::XdgDesktopFile,
        })
    }
}

fn format_background_portal_error(err: &AshpdError) -> String {
    match err {
        AshpdError::Response(ResponseError::Cancelled)
        | AshpdError::Portal(PortalError::Cancelled(_)) => {
            "Autostart permission request was cancelled or denied by the desktop portal".to_string()
        }
        AshpdError::Portal(PortalError::NotAllowed(_)) => {
            "Desktop portal denied permission to configure background autostart".to_string()
        }
        AshpdError::Response(ResponseError::Other) => {
            "Desktop Background portal rejected the autostart request".to_string()
        }
        AshpdError::PortalNotFound(_) | AshpdError::RequiresVersion(_, _) => format!(
            "Desktop Background portal (org.freedesktop.portal.Background) is unavailable on this desktop: {err}"
        ),
        other => format!("Failed to update Flatpak background autostart via desktop portal: {other}"),
    }
}

fn resolve_autostart_executable() -> Result<PathBuf, String> {
    let current = env::current_exe()
        .map_err(|e| format!("failed to resolve current ThrowBeam executable path: {e}"))?;
    let canonical_current = fs::canonicalize(&current).ok();
    let canonical_system = fs::canonicalize(SYSTEM_GUI_EXECUTABLE).ok();
    choose_autostart_executable(&current, canonical_current, canonical_system)
}

fn choose_autostart_executable(
    current_exe: &Path,
    canonical_current: Option<PathBuf>,
    canonical_system: Option<PathBuf>,
) -> Result<PathBuf, String> {
    let resolved = canonical_current.unwrap_or_else(|| current_exe.to_path_buf());
    let system_path = Path::new(SYSTEM_GUI_EXECUTABLE);
    let chosen =
        if resolved == system_path || canonical_system.as_deref() == Some(resolved.as_path()) {
            PathBuf::from(SYSTEM_GUI_EXECUTABLE)
        } else {
            resolved
        };
    validate_executable_path(&chosen)?;
    Ok(chosen)
}

fn validate_executable_path(exe: &Path) -> Result<&str, String> {
    let exe_str = exe.to_str().ok_or_else(|| {
        "cannot configure autostart: executable path is not valid UTF-8".to_string()
    })?;
    if exe_str.is_empty() {
        return Err("cannot configure autostart: executable path is empty".to_string());
    }
    if exe_str.contains('\n') || exe_str.contains('\r') || exe_str.contains('\0') {
        return Err(
            "cannot configure autostart: executable path contains invalid newline or control characters"
                .to_string(),
        );
    }
    Ok(exe_str)
}

/// Escapes a single `Exec` command-line argument according to the freedesktop Desktop Entry
/// Specification (v1.5), including both general desktop-entry string escaping (`\\`) and
/// `Exec` argument quoting plus literal `%` -> `%%` field-code escaping.
pub(crate) fn escape_desktop_exec_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty() || arg.chars().any(is_desktop_exec_reserved_char);
    if !needs_quotes {
        return arg.replace('%', "%%");
    }

    let mut out = String::with_capacity(arg.len() + 8);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            // Desktop-entry string unescaping runs before Exec quote unescaping:
            // literal `\` inside quotes -> `\\` after string decode -> `\\\\` in file.
            '\\' => out.push_str("\\\\\\\\"),
            // Literal `"`, `$`, `` ` `` inside quotes -> `\"`, `\$`, `` \` `` after string
            // decode -> `\\"`, `\\$`, `` \\` `` in file.
            '"' => out.push_str("\\\\\""),
            '$' => out.push_str("\\\\$"),
            '`' => out.push_str("\\\\`"),
            '%' => out.push_str("%%"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn is_desktop_exec_reserved_char(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t'
            | '\n'
            | '\r'
            | '"'
            | '\''
            | '\\'
            | '>'
            | '<'
            | '~'
            | '|'
            | '&'
            | ';'
            | '$'
            | '*'
            | '?'
            | '#'
            | '('
            | ')'
            | '`'
    )
}

/// Formats the freedesktop XDG Autostart `.desktop` entry contents for `exe`.
pub(crate) fn format_desktop_entry(exe: &Path) -> Result<String, String> {
    let exe_str = validate_executable_path(exe)?;
    let escaped_exe = escape_desktop_exec_arg(exe_str);
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.5\n\
         Name=ThrowBeam\n\
         Comment=Wirelessly cast your Linux screen and audio to compatible TVs and speakers\n\
         Exec={escaped_exe} --background\n\
         Icon=com.throwbeam.ThrowBeam\n\
         Terminal=false\n\
         Categories=AudioVideo;Video;TV;\n\
         StartupNotify=false\n\
         X-GNOME-Autostart-enabled=true\n"
    ))
}

/// Inspects an XDG Autostart `.desktop` file at `path` and returns `true` iff it exists and
/// its `[Desktop Entry]` section does not disable autostart via `Hidden=true` or
/// `X-GNOME-Autostart-enabled=false`.
pub(crate) fn read_xdg_autostart_at(path: &Path) -> bool {
    let Ok(contents) = read_bounded_utf8(path, MAX_STATE_FILE_BYTES) else {
        return false;
    };
    parse_xdg_autostart_enabled(&contents)
}

fn parse_xdg_autostart_enabled(contents: &str) -> bool {
    let mut in_desktop_entry = false;
    let mut hidden = false;
    let mut gnome_enabled = true;

    for (idx, raw_line) in contents.lines().enumerate() {
        let line = if idx == 0 {
            raw_line.strip_prefix('\u{feff}').unwrap_or(raw_line)
        } else {
            raw_line
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_desktop_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key == "Hidden" {
            if val.eq_ignore_ascii_case("true") {
                hidden = true;
            } else if val.eq_ignore_ascii_case("false") {
                hidden = false;
            }
        } else if key == "X-GNOME-Autostart-enabled" {
            if val.eq_ignore_ascii_case("false") {
                gnome_enabled = false;
            } else if val.eq_ignore_ascii_case("true") {
                gnome_enabled = true;
            }
        }
    }

    !hidden && gnome_enabled
}

/// Atomically writes an XDG Autostart `.desktop` entry for `exe` at `path` (`0755` parent
/// directory when newly created, `0644` file mode).
pub(crate) fn write_xdg_autostart_at(path: &Path, exe: &Path) -> Result<(), String> {
    let content = format_desktop_entry(exe)?;
    write_atomic_file(path, content.as_bytes(), 0o644, 0o755).map_err(|e| {
        format!(
            "failed to write autostart desktop entry '{}': {e}",
            path.display()
        )
    })
}

/// Removes an XDG Autostart `.desktop` entry at `path` (succeeding if already absent).
pub(crate) fn remove_xdg_autostart_at(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to remove autostart desktop entry '{}': {e}",
            path.display()
        )),
    }
}

/// Reads persisted Flatpak autostart state JSON from `path`, defaulting to `false` if absent,
/// unreadable, or malformed.
pub(crate) fn read_flatpak_autostart_state_at(path: &Path) -> bool {
    let Ok(raw) = read_bounded_utf8(path, MAX_STATE_FILE_BYTES) else {
        return false;
    };
    parse_flatpak_autostart_json(&raw).unwrap_or(false)
}

/// Atomically writes Flatpak autostart state JSON to `path` with `0600` permissions.
pub(crate) fn write_flatpak_autostart_state_at(path: &Path, enabled: bool) -> Result<(), String> {
    let json = format_flatpak_autostart_json(enabled);
    write_atomic_file(path, json.as_bytes(), 0o600, 0o700).map_err(|e| {
        format!(
            "failed to persist Flatpak autostart state '{}': {e}",
            path.display()
        )
    })
}

fn format_flatpak_autostart_json(enabled: bool) -> String {
    format!("{{\n  \"enabled\": {enabled}\n}}\n")
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds maximum size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn write_atomic_file(
    path: &Path,
    contents: &[u8],
    file_mode: u32,
    dir_mode: u32,
) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let existed = parent.exists();
        DirBuilder::new()
            .recursive(true)
            .mode(dir_mode)
            .create(parent)?;
        if !existed {
            fs::set_permissions(parent, fs::Permissions::from_mode(dir_mode))?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("autostart");
    let pid = std::process::id();

    let mut opened: Option<(PathBuf, fs::File)> = None;
    for _ in 0..16 {
        let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(file_mode)
            .open(&tmp_path)
        {
            Ok(file) => {
                opened = Some((tmp_path, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    let (tmp_path, mut file) = opened.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file for atomic write",
        )
    })?;

    let write_res = (|| -> io::Result<()> {
        // Enforce exact mode bits regardless of process umask.
        file.set_permissions(fs::Permissions::from_mode(file_mode))?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Minimal strict RFC 8259 JSON cursor extracting the top-level `"enabled"` boolean without
/// introducing a `serde_json` dependency into `throwbeam-linux`.
struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
        Self {
            bytes: stripped.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn eat_byte(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn eat_literal(&mut self, lit: &[u8]) -> bool {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_bool(&mut self) -> Option<bool> {
        if self.eat_literal(b"true") {
            Some(true)
        } else if self.eat_literal(b"false") {
            Some(false)
        } else {
            None
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.bytes.get(self.pos..self.pos + 4)?;
        let mut val = 0u16;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return None,
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Some(val)
    }

    fn parse_string(&mut self) -> Option<String> {
        if !self.eat_byte(b'"') {
            return None;
        }
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek()?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // UTF-16 surrogate pair
                                if !self.eat_literal(b"\\u") {
                                    return None;
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return None;
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                out.push(char::from_u32(combined)?);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return None;
                            } else {
                                out.push(char::from_u32(u32::from(code))?);
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None,
                _ => {
                    let tail = std::str::from_utf8(self.bytes.get(self.pos..)?).ok()?;
                    let ch = tail.chars().next()?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        None
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => {
                self.pos += 1;
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Some(())
    }

    fn skip_value(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'"' => {
                let _ = self.parse_string()?;
                Some(())
            }
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.eat_byte(b'}') {
                    return Some(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    if !self.eat_byte(b':') {
                        return None;
                    }
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    if self.eat_byte(b'}') {
                        return Some(());
                    }
                    if !self.eat_byte(b',') {
                        return None;
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.eat_byte(b']') {
                    return Some(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    if self.eat_byte(b']') {
                        return Some(());
                    }
                    if !self.eat_byte(b',') {
                        return None;
                    }
                }
            }
            b't' => self.eat_literal(b"true").then_some(()),
            b'f' => self.eat_literal(b"false").then_some(()),
            b'n' => self.eat_literal(b"null").then_some(()),
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => None,
        }
    }
}

fn parse_flatpak_autostart_json(raw: &str) -> Option<bool> {
    let mut cursor = JsonCursor::new(raw);
    cursor.skip_ws();
    if !cursor.eat_byte(b'{') {
        return None;
    }
    cursor.skip_ws();
    let mut enabled: Option<bool> = None;
    if !cursor.eat_byte(b'}') {
        loop {
            cursor.skip_ws();
            let key = cursor.parse_string()?;
            cursor.skip_ws();
            if !cursor.eat_byte(b':') {
                return None;
            }
            cursor.skip_ws();
            if key == "enabled" {
                enabled = Some(cursor.parse_bool()?);
            } else {
                cursor.skip_value(1)?;
            }
            cursor.skip_ws();
            if cursor.eat_byte(b'}') {
                break;
            }
            if !cursor.eat_byte(b',') {
                return None;
            }
        }
    }
    cursor.skip_ws();
    if cursor.pos != cursor.bytes.len() {
        return None;
    }
    enabled
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Self {
            let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "throwbeam_autostart_test_{label}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create isolated test tempdir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_is_flatpak_sandbox_at_marker_detection() {
        let dir = TestTempDir::new("flatpak_marker");
        let marker = dir.path().join(".flatpak-info");
        assert!(!is_flatpak_sandbox_at(&marker));
        fs::write(&marker, "[Application]\nname=com.throwbeam.ThrowBeam\n").expect("write marker");
        assert!(is_flatpak_sandbox_at(&marker));
    }

    #[test]
    fn test_resolve_autostart_desktop_path_precedence_and_validation() {
        assert_eq!(
            resolve_autostart_desktop_path(
                Some(OsStr::new("/custom/xdg")),
                Some(OsStr::new("/home/alice")),
            )
            .expect("xdg config path"),
            PathBuf::from("/custom/xdg/autostart/com.throwbeam.ThrowBeam.desktop")
        );

        // Relative or empty XDG_CONFIG_HOME falls back to $HOME/.config per XDG spec.
        assert_eq!(
            resolve_autostart_desktop_path(
                Some(OsStr::new("relative/cfg")),
                Some(OsStr::new("/home/alice")),
            )
            .expect("fallback to home"),
            PathBuf::from("/home/alice/.config/autostart/com.throwbeam.ThrowBeam.desktop")
        );
        assert_eq!(
            resolve_autostart_desktop_path(Some(OsStr::new("")), Some(OsStr::new("/home/alice")))
                .expect("empty xdg fallback"),
            PathBuf::from("/home/alice/.config/autostart/com.throwbeam.ThrowBeam.desktop")
        );

        // Missing/relative both yields error.
        assert!(resolve_autostart_desktop_path(None, None).is_err());
        assert!(resolve_autostart_desktop_path(
            Some(OsStr::new("rel")),
            Some(OsStr::new("relhome"))
        )
        .is_err());
    }

    #[test]
    fn test_resolve_flatpak_state_path_precedence() {
        assert_eq!(
            resolve_flatpak_state_path(
                Some(OsStr::new("/var/app/state")),
                Some(OsStr::new("/home/alice")),
            )
            .expect("xdg state path"),
            PathBuf::from("/var/app/state/throwbeam/autostart.json")
        );
        assert_eq!(
            resolve_flatpak_state_path(
                Some(OsStr::new("relative")),
                Some(OsStr::new("/home/alice")),
            )
            .expect("home state fallback"),
            PathBuf::from("/home/alice/.local/state/throwbeam/autostart.json")
        );
        assert!(resolve_flatpak_state_path(None, None).is_err());
    }

    #[test]
    fn test_escape_desktop_exec_arg_spec_cases() {
        // Plain path without reserved characters stays unquoted.
        assert_eq!(
            escape_desktop_exec_arg("/usr/bin/throwbeam-gui"),
            "/usr/bin/throwbeam-gui"
        );
        // Spaces require quoting.
        assert_eq!(
            escape_desktop_exec_arg("/opt/My Apps/throwbeam-gui"),
            "\"/opt/My Apps/throwbeam-gui\""
        );
        // Double quotes inside quoted arg need desktop-string + Exec escaping (`\\"`).
        assert_eq!(
            escape_desktop_exec_arg("/opt/a\"b/throwbeam-gui"),
            "\"/opt/a\\\\\"b/throwbeam-gui\""
        );
        // Literal backslash inside quoted arg requires four backslashes (`\\\\`).
        assert_eq!(
            escape_desktop_exec_arg("/opt/a\\b/throwbeam-gui"),
            "\"/opt/a\\\\\\\\b/throwbeam-gui\""
        );
        // Dollar sign inside quoted arg requires `\\$`.
        assert_eq!(
            escape_desktop_exec_arg("/opt/a$b/throwbeam-gui"),
            "\"/opt/a\\\\$b/throwbeam-gui\""
        );
        // Backtick inside quoted arg requires `` \\` ``.
        assert_eq!(
            escape_desktop_exec_arg("/opt/a`b/throwbeam-gui"),
            "\"/opt/a\\\\`b/throwbeam-gui\""
        );
        // Literal percent escapes to `%%` both unquoted and quoted.
        assert_eq!(
            escape_desktop_exec_arg("/opt/100%fast/throwbeam-gui"),
            "/opt/100%%fast/throwbeam-gui"
        );
        assert_eq!(
            escape_desktop_exec_arg("/opt/100% fast/throwbeam-gui"),
            "\"/opt/100%% fast/throwbeam-gui\""
        );
        // Combined special characters.
        assert_eq!(
            escape_desktop_exec_arg("/opt/all \"$\\`%/throwbeam-gui"),
            "\"/opt/all \\\\\"\\\\$\\\\\\\\\\\\`%%/throwbeam-gui\""
        );
    }

    #[test]
    fn test_choose_autostart_executable_prefers_system_path_and_rejects_newlines() {
        let sys = PathBuf::from("/usr/bin/throwbeam-gui");
        assert_eq!(
            choose_autostart_executable(Path::new("/bin/throwbeam-gui"), Some(sys.clone()), None)
                .expect("prefers /usr/bin/throwbeam-gui"),
            sys
        );

        let target = PathBuf::from("/usr/lib/throwbeam/throwbeam-gui");
        assert_eq!(
            choose_autostart_executable(
                Path::new("/usr/lib/throwbeam/throwbeam-gui"),
                Some(target.clone()),
                Some(target),
            )
            .expect("symlinked system path resolves to /usr/bin/throwbeam-gui"),
            sys
        );

        let custom = PathBuf::from("/home/alice/.local/bin/throwbeam-gui");
        assert_eq!(
            choose_autostart_executable(&custom, Some(custom.clone()), None)
                .expect("custom path preserved"),
            custom
        );

        assert!(choose_autostart_executable(Path::new("/tmp/bad\nExec=evil"), None, None).is_err());
        assert!(choose_autostart_executable(Path::new("/tmp/bad\rExec=evil"), None, None).is_err());
        assert!(format_desktop_entry(Path::new("/tmp/bad\nline")).is_err());
        assert!(format_desktop_entry(Path::new("/tmp/bad\rline")).is_err());
    }

    #[test]
    fn test_xdg_autostart_write_read_remove_roundtrip_and_permissions() {
        let dir = TestTempDir::new("xdg_roundtrip");
        let autostart_dir = dir.path().join("autostart");
        let desktop_path = autostart_dir.join(AUTOSTART_DESKTOP_FILENAME);

        assert!(!read_xdg_autostart_at(&desktop_path));

        write_xdg_autostart_at(&desktop_path, Path::new("/usr/bin/throwbeam-gui"))
            .expect("write desktop entry");
        assert!(read_xdg_autostart_at(&desktop_path));

        let dir_mode = fs::metadata(&autostart_dir)
            .expect("autostart dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o755);

        let file_mode = fs::metadata(&desktop_path)
            .expect("desktop file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o644);

        let raw = fs::read_to_string(&desktop_path).expect("read written desktop file");
        assert!(raw.contains("[Desktop Entry]\n"));
        assert!(raw.contains("Type=Application\n"));
        assert!(raw.contains("Version=1.5\n"));
        assert!(raw.contains("Name=ThrowBeam\n"));
        assert!(raw.contains("Exec=/usr/bin/throwbeam-gui --background\n"));
        assert!(raw.contains("Icon=com.throwbeam.ThrowBeam\n"));
        assert!(raw.contains("Terminal=false\n"));
        assert!(raw.contains("Categories=AudioVideo;Video;TV;\n"));
        assert!(raw.contains("StartupNotify=false\n"));
        assert!(raw.contains("X-GNOME-Autostart-enabled=true\n"));

        // Ensure no leftover temporary files remain in the autostart directory.
        let entries: Vec<_> = fs::read_dir(&autostart_dir)
            .expect("list autostart dir")
            .map(|e| e.expect("dir entry").file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], AUTOSTART_DESKTOP_FILENAME);

        // Overwriting an existing Hidden=true desktop file atomically re-enables autostart.
        fs::write(
            &desktop_path,
            "[Desktop Entry]\nType=Application\nName=ThrowBeam\nHidden=true\n",
        )
        .expect("seed hidden desktop file");
        assert!(!read_xdg_autostart_at(&desktop_path));
        write_xdg_autostart_at(&desktop_path, Path::new("/usr/bin/throwbeam-gui"))
            .expect("overwrite hidden desktop entry");
        assert!(read_xdg_autostart_at(&desktop_path));

        remove_xdg_autostart_at(&desktop_path).expect("first remove");
        assert!(!desktop_path.exists());
        assert!(!read_xdg_autostart_at(&desktop_path));

        // Second remove is idempotent.
        remove_xdg_autostart_at(&desktop_path).expect("idempotent second remove");
    }

    #[test]
    fn test_xdg_autostart_parsing_flags_comments_and_extra_sections() {
        let dir = TestTempDir::new("xdg_parse");
        let desktop_path = dir.path().join(AUTOSTART_DESKTOP_FILENAME);

        // Hidden=true disables autostart (case-insensitive + trimmed).
        fs::write(
            &desktop_path,
            "[Desktop Entry]\nType=Application\nName=ThrowBeam\nHidden = TRUE \n",
        )
        .expect("write hidden desktop entry");
        assert!(!read_xdg_autostart_at(&desktop_path));

        // X-GNOME-Autostart-enabled=false disables autostart (case-insensitive + trimmed).
        fs::write(
            &desktop_path,
            "[Desktop Entry]\nType=Application\nName=ThrowBeam\nX-GNOME-Autostart-enabled = False \n",
        )
        .expect("write gnome disabled desktop entry");
        assert!(!read_xdg_autostart_at(&desktop_path));

        // Comments, blank lines, and extra sections must not confuse `[Desktop Entry]` parsing.
        fs::write(
            &desktop_path,
            "\
# Leading comment
# Hidden=true
# X-GNOME-Autostart-enabled=false

Hidden=true

[Desktop Entry]
# Hidden=true
Type=Application
Name=ThrowBeam
Exec=/usr/bin/throwbeam-gui --background
X-GNOME-Autostart-enabled=true

[Desktop Action OpenInspector]
Name=Open ThrowBeam
Exec=/usr/bin/throwbeam-gui --inspector
Hidden=true
X-GNOME-Autostart-enabled=false
",
        )
        .expect("write multi-section desktop entry");
        assert!(read_xdg_autostart_at(&desktop_path));

        // Returning to `[Desktop Entry]` with explicit Hidden=false / enabled=true stays enabled.
        fs::write(
            &desktop_path,
            "\u{feff}[Desktop Entry]\r\nType=Application\r\nHidden=false\r\nX-GNOME-Autostart-enabled=TRUE\r\n",
        )
        .expect("write bom crlf desktop entry");
        assert!(read_xdg_autostart_at(&desktop_path));
    }

    #[test]
    fn test_flatpak_state_json_roundtrip_and_malformed_handling() {
        let dir = TestTempDir::new("flatpak_state");
        let state_path = dir.path().join("throwbeam").join("autostart.json");

        // Absent file defaults to false.
        assert!(!read_flatpak_autostart_state_at(&state_path));

        // Round-trip true with 0600 permissions.
        write_flatpak_autostart_state_at(&state_path, true).expect("write true");
        assert!(read_flatpak_autostart_state_at(&state_path));
        let mode = fs::metadata(&state_path)
            .expect("state metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // Round-trip false.
        write_flatpak_autostart_state_at(&state_path, false).expect("write false");
        assert!(!read_flatpak_autostart_state_at(&state_path));

        // Extra fields and nested objects must not fool the top-level `"enabled"` reader.
        fs::write(
            &state_path,
            r#"{"note": "\"enabled\": true", "nested": {"enabled": true}, "count": 42, "enabled": false}"#,
        )
        .expect("write complex json");
        assert!(!read_flatpak_autostart_state_at(&state_path));

        fs::write(
            &state_path,
            r#"{"nested": {"enabled": false}, "tags": ["a", 1, null, true], "enabled": true}"#,
        )
        .expect("write complex true json");
        assert!(read_flatpak_autostart_state_at(&state_path));

        // Malformed JSON or non-boolean `"enabled"` safely defaults to false.
        for bad in [
            "",
            "not json",
            r#"{"enabled": "true"}"#,
            r#"{"enabled": true,}"#,
            r#"{"other": true}"#,
            r#"{"enabled": true} trailing"#,
        ] {
            fs::write(&state_path, bad).expect("write malformed json");
            assert!(
                !read_flatpak_autostart_state_at(&state_path),
                "expected false for malformed/non-matching JSON: {bad:?}"
            );
        }
    }

    #[test]
    fn test_generated_desktop_entry_desktop_file_validate_compatibility() {
        let dir = TestTempDir::new("desktop_validate");
        let exe_cases = [
            "/usr/bin/throwbeam-gui",
            "/opt/My Apps/throwbeam-gui",
            "/opt/a\"b/throwbeam-gui",
            "/opt/a\\b/throwbeam-gui",
            "/opt/a$b/throwbeam-gui",
            "/opt/100%fast/throwbeam-gui",
            "/opt/100% fast/throwbeam-gui",
            "/opt/all \"$\\`% chars/throwbeam-gui",
        ];

        for (idx, exe) in exe_cases.iter().enumerate() {
            let desktop_path = dir.path().join(format!("case-{idx}.desktop"));
            write_xdg_autostart_at(&desktop_path, Path::new(exe))
                .expect("write desktop file for validation");

            let content = fs::read_to_string(&desktop_path).expect("read generated desktop");
            let mut lines = content.lines();
            assert_eq!(lines.next(), Some("[Desktop Entry]"));
            assert!(content.contains("Type=Application\n"));
            assert!(content.contains("Version=1.5\n"));
            assert!(content.contains("Icon=com.throwbeam.ThrowBeam\n"));
            assert!(content.contains("Categories=AudioVideo;Video;TV;\n"));
            assert!(content.contains("X-GNOME-Autostart-enabled=true\n"));
            let exec_line = content
                .lines()
                .find(|l| l.starts_with("Exec="))
                .expect("Exec line present");
            assert!(exec_line.ends_with(" --background"));

            // When `desktop-file-validate` is installed on the host, run it directly to verify
            // full freedesktop Desktop Entry v1.5 syntax compliance.
            match Command::new("desktop-file-validate")
                .arg(&desktop_path)
                .output()
            {
                Ok(output) => {
                    assert!(
                        output.status.success(),
                        "desktop-file-validate failed for exe {exe:?}:\nstdout: {}\nstderr: {}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => panic!("failed to invoke desktop-file-validate: {e}"),
            }
        }
    }

    #[test]
    fn test_format_background_portal_error_user_friendly_messages() {
        let cancelled =
            format_background_portal_error(&AshpdError::Response(ResponseError::Cancelled));
        assert!(cancelled.to_ascii_lowercase().contains("cancelled"));

        let denied = format_background_portal_error(&AshpdError::Portal(PortalError::NotAllowed(
            "denied".to_string(),
        )));
        assert!(denied.to_ascii_lowercase().contains("denied"));

        let rejected = format_background_portal_error(&AshpdError::Response(ResponseError::Other));
        assert!(rejected.to_ascii_lowercase().contains("rejected"));
    }
}
