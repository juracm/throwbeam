// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Wayland `xdg-desktop-portal` `ScreenCast` session management and restore-token storage.
//!
//! Uses `ashpd` to request monitor, single-window, or virtual extended display PipeWire streams
//! across Wayland compositors (GNOME Mutter, KDE KWin, Hyprland, Sway, and niri), persists
//! per-mode `restore_token` files with `0600` permissions in user-private XDG directories,
//! validates compositor source/cursor capabilities, and monitors D-Bus session closure.

use std::env;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
    StartCastOptions,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode, ResponseError, Session};
use ashpd::{Error as AshpdError, PortalError, WindowIdentifier};
use throwbeam_core::{encode_hex, CaptureTargetMode, CoreError};
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

/// Maximum portal restore token file size accepted on read/write (16 KiB).
pub const MAX_RESTORE_TOKEN_BYTES: usize = 16 * 1024;

static PORTAL_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Persistent storage for Wayland `xdg-desktop-portal` ScreenCast `restore_token`s.
///
/// Defaults to `$XDG_STATE_HOME/throwbeam/portal_restore_token`, falling back to
/// `~/.local/state/throwbeam/portal_restore_token` and then
/// `$XDG_RUNTIME_DIR/throwbeam/portal_restore_token` with `0600` file permissions.
/// Never falls back to world-writable directories such as `/tmp`.
#[derive(Debug, Clone)]
pub struct PortalRestoreTokenStore {
    path: PathBuf,
}

impl PortalRestoreTokenStore {
    /// Constructs a store targeting the standard user-private `restore_token` path, or `None`
    /// when none of `XDG_STATE_HOME`, `HOME`, or `XDG_RUNTIME_DIR` are set.
    pub fn default_store() -> Option<Self> {
        default_restore_token_path().map(|path| Self { path })
    }

    /// Constructs a per-capture-mode restore token store so switching between Monitor, Window,
    /// and Virtual Extended Display in the tray never clobbers another mode's saved token.
    ///
    /// Returns `None` if no user-private state or runtime directory is configured in the
    /// environment (never falls back to `/tmp`).
    ///
    /// For `PrimaryMonitor`, falls back to reading the legacy `portal_restore_token` file if the
    /// mode-specific file does not yet exist.
    pub fn for_mode(mode: &CaptureTargetMode) -> Option<Self> {
        let base = default_restore_token_path()?;
        Some(Self::for_mode_with_base(base, mode))
    }

    fn for_mode_with_base(base: PathBuf, mode: &CaptureTargetMode) -> Self {
        let file_name = match mode {
            CaptureTargetMode::PrimaryMonitor { .. } => "portal_restore_token_monitor",
            CaptureTargetMode::SingleWindow { .. } => "portal_restore_token_window",
            CaptureTargetMode::VirtualExtendedDisplay { .. } => "portal_restore_token_virtual",
        };
        Self {
            path: base.with_file_name(file_name),
        }
    }

    /// Constructs a store at an explicit path (useful for deterministic unit tests).
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the filesystem path used to persist the portal `restore_token`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns `true` if a non-empty persisted `restore_token` is available for this store.
    pub fn has_token(&self) -> bool {
        self.load().ok().flatten().is_some()
    }

    /// Loads a previously persisted `restore_token` into a zeroizing buffer, returning `None` if
    /// absent or empty.
    ///
    /// Rejects symlinks, non-regular files, and files exceeding `16 KiB`.
    pub fn load_zeroizing(&self) -> Result<Option<Zeroizing<String>>, CoreError> {
        match read_restore_token_file(&self.path) {
            Ok(Some(token)) => Ok(Some(token)),
            Ok(None) => {
                // Backwards-compatible fallback for PrimaryMonitor reading legacy
                // `portal_restore_token` in the same state directory (only when primary file
                // is absent, using the same symlink/size/zeroize hardening).
                if fs::symlink_metadata(&self.path).is_err()
                    && self.path.file_name().and_then(|n| n.to_str())
                        == Some("portal_restore_token_monitor")
                {
                    let legacy = self.path.with_file_name("portal_restore_token");
                    return read_restore_token_file(&legacy);
                }
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Loads a previously persisted `restore_token`, returning `None` if absent or empty.
    ///
    /// Rejects symlinks, non-regular files, and files exceeding `16 KiB`.
    pub fn load(&self) -> Result<Option<String>, CoreError> {
        self.load_zeroizing()
            .map(|opt| opt.map(|tok| (*tok).clone()))
    }

    /// Atomically persists `token` with `0600` permissions using `O_CREAT | O_EXCL` with a
    /// cryptographic random nonce, enforcing `0700` on the `throwbeam/` parent directory and
    /// rejecting symlinks.
    pub fn save(&self, token: &str) -> Result<(), CoreError> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return self.clear();
        }
        if trimmed.len() > MAX_RESTORE_TOKEN_BYTES {
            return Err(CoreError::Capture(format!(
                "portal restore token exceeds maximum size of {MAX_RESTORE_TOKEN_BYTES} bytes"
            )));
        }

        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(parent_meta) = fs::symlink_metadata(parent) {
                if parent_meta.file_type().is_symlink() {
                    return Err(CoreError::Capture(format!(
                        "refusing to write portal restore token into symlink directory '{}'",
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
                    CoreError::Capture(format!(
                        "failed to create portal restore token directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            if !parent_existed || parent.file_name() == Some(OsStr::new("throwbeam")) {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    CoreError::Capture(format!(
                        "failed to enforce 0700 permissions on portal restore token directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        if let Ok(dest_meta) = fs::symlink_metadata(&self.path) {
            if dest_meta.file_type().is_symlink() {
                return Err(CoreError::Capture(format!(
                    "refusing to overwrite portal restore token symlink '{}'",
                    self.path.display()
                )));
            }
            if !dest_meta.file_type().is_file() {
                return Err(CoreError::Capture(format!(
                    "refusing to overwrite non-regular portal restore token path '{}'",
                    self.path.display()
                )));
            }
        }

        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("portal_restore_token");
        let pid = std::process::id();

        let mut created: Option<(PathBuf, fs::File)> = None;
        for _ in 0..16 {
            let seq = PORTAL_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut nonce = [0u8; 8];
            getrandom::getrandom(&mut nonce).map_err(|e| {
                CoreError::Capture(format!(
                    "failed to generate random nonce for portal restore token temp file: {e}"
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
                    return Err(CoreError::Capture(format!(
                        "failed to create temporary portal restore token file '{}': {e}",
                        candidate.display()
                    )));
                }
            }
        }

        let (tmp_path, mut file) = created.ok_or_else(|| {
            CoreError::Capture(
                "failed to allocate unique temporary file for portal restore token".to_string(),
            )
        })?;

        let payload = Zeroizing::new(format!("{trimmed}\n"));
        let write_res = (|| -> std::io::Result<()> {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(payload.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();
        drop(payload);

        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Capture(format!(
                "failed to persist portal restore token '{}': {e}",
                self.path.display()
            )));
        }
        Ok(())
    }

    /// Removes any stored `restore_token` (e.g., after revocation or rejection by the portal).
    pub fn clear(&self) -> Result<(), CoreError> {
        if self.path.file_name().and_then(|n| n.to_str()) == Some("portal_restore_token_monitor") {
            let legacy = self.path.with_file_name("portal_restore_token");
            let _ = fs::remove_file(&legacy);
        }
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(CoreError::Capture(format!(
                "failed to clear portal restore token '{}': {e}",
                self.path.display()
            ))),
        }
    }
}

fn read_restore_token_file(path: &Path) -> Result<Option<Zeroizing<String>>, CoreError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CoreError::Capture(format!(
                "failed to stat portal restore token '{}': {e}",
                path.display()
            )));
        }
    };

    if meta.file_type().is_symlink() {
        return Err(CoreError::Capture(format!(
            "refusing to read portal restore token symlink '{}'",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(CoreError::Capture(format!(
            "refusing to read non-regular portal restore token '{}'",
            path.display()
        )));
    }
    if meta.len() > MAX_RESTORE_TOKEN_BYTES as u64 {
        return Err(CoreError::Capture(format!(
            "portal restore token '{}' exceeds maximum size of {MAX_RESTORE_TOKEN_BYTES} bytes",
            path.display()
        )));
    }

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            CoreError::Capture(format!(
                "failed to open portal restore token '{}': {e}",
                path.display()
            ))
        })?;

    let fd_meta = file.metadata().map_err(|e| {
        CoreError::Capture(format!(
            "failed to inspect portal restore token '{}': {e}",
            path.display()
        ))
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(CoreError::Capture(format!(
            "refusing to read non-regular portal restore token '{}'",
            path.display()
        )));
    }

    let mut raw_bytes = Zeroizing::new(Vec::new());
    let limit = (MAX_RESTORE_TOKEN_BYTES as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut raw_bytes).map_err(|e| {
        CoreError::Capture(format!(
            "failed to read portal restore token '{}': {e}",
            path.display()
        ))
    })?;

    if raw_bytes.len() > MAX_RESTORE_TOKEN_BYTES {
        return Err(CoreError::Capture(format!(
            "portal restore token '{}' exceeds maximum size of {MAX_RESTORE_TOKEN_BYTES} bytes",
            path.display()
        )));
    }

    let raw_str = Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw_bytes)).map_err(
        |e| {
            let err_msg = e.utf8_error().to_string();
            let mut bad_bytes = e.into_bytes();
            bad_bytes.zeroize();
            CoreError::Capture(format!(
                "portal restore token '{}' is not valid UTF-8: {err_msg}",
                path.display()
            ))
        },
    )?);
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Zeroizing::new(trimmed.to_string())))
    }
}

/// Resolves the user-private `restore_token` path:
/// 1. `$XDG_STATE_HOME/throwbeam/portal_restore_token`
/// 2. `$HOME/.local/state/throwbeam/portal_restore_token`
/// 3. `$XDG_RUNTIME_DIR/throwbeam/portal_restore_token`
///
/// Requires an absolute directory path and returns `None` if none of those environment variables
/// are set to an absolute path (never falls back to `/tmp` or CWD).
pub fn default_restore_token_path() -> Option<PathBuf> {
    let xdg_state_home = env::var("XDG_STATE_HOME").ok();
    let home = env::var("HOME").ok();
    let xdg_runtime_dir = env::var("XDG_RUNTIME_DIR").ok();
    resolve_restore_token_path(
        xdg_state_home.as_deref(),
        home.as_deref(),
        xdg_runtime_dir.as_deref(),
    )
}

fn resolve_restore_token_path(
    xdg_state_home: Option<&str>,
    home: Option<&str>,
    xdg_runtime_dir: Option<&str>,
) -> Option<PathBuf> {
    if let Some(state_home) = xdg_state_home.map(str::trim).filter(|s| !s.is_empty()) {
        let p = Path::new(state_home);
        if p.is_absolute() {
            return Some(p.join("throwbeam").join("portal_restore_token"));
        }
    }
    if let Some(home_dir) = home.map(str::trim).filter(|s| !s.is_empty()) {
        let p = Path::new(home_dir);
        if p.is_absolute() {
            return Some(
                p.join(".local")
                    .join("state")
                    .join("throwbeam")
                    .join("portal_restore_token"),
            );
        }
    }
    if let Some(runtime_dir) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let p = Path::new(runtime_dir);
        if p.is_absolute() {
            return Some(p.join("throwbeam").join("portal_restore_token"));
        }
    }
    None
}

#[derive(Default)]
struct PortalCloseWatcherState {
    closed_externally: bool,
    callbacks: Vec<Box<dyn FnOnce() + Send + 'static>>,
}

fn trigger_external_portal_close(
    closing_intentionally: &AtomicBool,
    watcher_state: &Mutex<PortalCloseWatcherState>,
) {
    if closing_intentionally.load(Ordering::Acquire) {
        return;
    }
    let callbacks = {
        let mut guard = watcher_state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed_externally {
            return;
        }
        guard.closed_externally = true;
        std::mem::take(&mut guard.callbacks)
    };
    for cb in callbacks {
        cb();
    }
}

/// Active `org.freedesktop.portal.ScreenCast` session handle.
///
/// Keeps the portal `Session` alive for the lifetime of the PipeWire video capture stream and
/// monitors `org.freedesktop.portal.Session::Closed` over D-Bus so closing a shared window (or
/// clicking GNOME's Stop Sharing indicator) is detected immediately.
pub struct PortalStreamHandle {
    /// Negotiated PipeWire node ID for the captured monitor, window, or virtual display.
    pub pw_node_id: u32,
    /// Authenticated PipeWire remote socket descriptor returned by `OpenPipeWireRemote`.
    pub pipewire_fd: OwnedFd,
    /// Initial portal-reported dimensions `(width, height)`, if provided by the compositor.
    pub size: Option<(u32, u32)>,
    /// Newly issued `restore_token` (already saved when a `PortalRestoreTokenStore` was supplied).
    pub restore_token: Option<String>,
    closing_intentionally: Arc<AtomicBool>,
    watcher_state: Arc<Mutex<PortalCloseWatcherState>>,
    closed_watcher_task: Option<JoinHandle<()>>,
    /// Portal session guard — dropping or calling `close()` terminates the compositor stream.
    session: Option<Arc<Session<Screencast>>>,
}

impl PortalStreamHandle {
    /// Registers a one-shot callback invoked immediately if the compositor/portal closes this
    /// session externally (e.g., the shared window closed or the user clicked Stop Sharing).
    ///
    /// Never fires when [`PortalStreamHandle::close`] or `Drop` terminates the session intentionally.
    pub fn on_external_close<F>(&self, callback: F)
    where
        F: FnOnce() + Send + 'static,
    {
        if self.closing_intentionally.load(Ordering::Acquire) {
            return;
        }
        let invoke_now = {
            let mut guard = self.watcher_state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closed_externally {
                true
            } else {
                guard.callbacks.push(Box::new(callback));
                return;
            }
        };
        if invoke_now {
            callback();
        }
    }

    /// Returns `true` if the compositor/portal closed this session externally.
    pub fn is_closed_externally(&self) -> bool {
        self.watcher_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed_externally
    }

    /// Explicitly closes the `org.freedesktop.portal.ScreenCast` session over D-Bus.
    pub async fn close(mut self) -> Result<(), CoreError> {
        self.closing_intentionally.store(true, Ordering::Release);
        if let Some(task) = self.closed_watcher_task.take() {
            task.abort();
        }
        let already_closed = {
            let mut guard = self.watcher_state.lock().unwrap_or_else(|e| e.into_inner());
            guard.callbacks.clear();
            guard.closed_externally
        };
        if let Some(session) = self.session.take() {
            if !already_closed {
                session.close().await.map_err(|e| {
                    CoreError::Capture(format!("failed to close ScreenCast portal session: {e}"))
                })?;
            }
        }
        Ok(())
    }
}

impl Drop for PortalStreamHandle {
    fn drop(&mut self) {
        self.closing_intentionally.store(true, Ordering::Release);
        if let Some(ref mut tok) = self.restore_token {
            tok.zeroize();
        }
        if let Some(task) = self.closed_watcher_task.take() {
            task.abort();
        }
        let already_closed = {
            let mut guard = self.watcher_state.lock().unwrap_or_else(|e| e.into_inner());
            guard.callbacks.clear();
            guard.closed_externally
        };
        if let Some(session) = self.session.take() {
            if !already_closed {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        let _ = session.close().await;
                    });
                }
            }
        }
    }
}

fn source_type_for_mode(mode: &CaptureTargetMode) -> SourceType {
    match mode {
        CaptureTargetMode::PrimaryMonitor { .. } => SourceType::MONITOR,
        CaptureTargetMode::SingleWindow { .. } => SourceType::WINDOW,
        CaptureTargetMode::VirtualExtendedDisplay { .. } => SourceType::VIRTUAL,
    }
}

fn mode_display_name(mode: &CaptureTargetMode) -> &'static str {
    match mode {
        CaptureTargetMode::PrimaryMonitor { .. } => "Primary Monitor",
        CaptureTargetMode::SingleWindow { .. } => "Single Window",
        CaptureTargetMode::VirtualExtendedDisplay { .. } => "Virtual Extended Display",
    }
}

fn format_source_types(types: SourceType) -> String {
    let mut parts = Vec::with_capacity(3);
    if types.contains(SourceType::MONITOR) {
        parts.push("Monitor");
    }
    if types.contains(SourceType::WINDOW) {
        parts.push("Window");
    }
    if types.contains(SourceType::VIRTUAL) {
        parts.push("Virtual Display");
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(", ")
    }
}

/// Validates that the active Wayland `ScreenCast` portal supports the requested capture mode
/// (e.g., `xdg-desktop-portal-wlr` supports `MONITOR` only, while `xdg-desktop-portal-hyprland`
/// and `niri` typically omit `VIRTUAL`).
fn validate_portal_source_support(
    mode: &CaptureTargetMode,
    available_sources: Option<SourceType>,
    portal_version: u32,
) -> Result<(), CoreError> {
    if matches!(mode, CaptureTargetMode::VirtualExtendedDisplay { .. })
        && portal_version > 0
        && portal_version < 3
    {
        return Err(CoreError::Capture(format!(
            "Wayland ScreenCast portal v{portal_version} does not support Virtual Extended Displays \
             (requires portal v3+); switch to Primary Monitor or Single Window mode"
        )));
    }
    let requested = source_type_for_mode(mode);
    if let Some(avail) = available_sources {
        if !avail.is_empty() && !avail.contains(requested) {
            let available_list = format_source_types(avail);
            let hint = if avail.contains(SourceType::MONITOR) && avail.contains(SourceType::WINDOW)
            {
                "switch to Primary Monitor or Single Window mode"
            } else if avail.contains(SourceType::MONITOR) {
                "switch to Primary Monitor mode"
            } else {
                "choose a capture mode supported by your compositor portal"
            };
            return Err(CoreError::Capture(format!(
                "Wayland compositor ScreenCast portal does not support {} capture \
                 (available sources: {available_list}); {hint}",
                mode_display_name(mode)
            )));
        }
    }
    Ok(())
}

/// Picks the best cursor mode supported by the compositor portal (`EMBEDDED` preferred, falling
/// back cleanly to `HIDDEN` / `METADATA`, or `None` on pre-v2 portals).
fn choose_cursor_mode(
    available_modes: Option<CursorMode>,
    portal_version: u32,
) -> Option<CursorMode> {
    if portal_version > 0 && portal_version < 2 {
        return None;
    }
    if let Some(avail) = available_modes {
        if !avail.is_empty() {
            if avail.contains(CursorMode::EMBEDDED) {
                return Some(CursorMode::EMBEDDED);
            }
            if avail.contains(CursorMode::HIDDEN) {
                return Some(CursorMode::HIDDEN);
            }
            if avail.contains(CursorMode::METADATA) {
                return Some(CursorMode::METADATA);
            }
            return None;
        }
    }
    Some(CursorMode::EMBEDDED)
}

/// `persist_mode` and `restore_token` were introduced in `org.freedesktop.portal.ScreenCast` v4.
#[inline]
fn portal_supports_restore_token(portal_version: u32) -> bool {
    portal_version == 0 || portal_version >= 4
}

fn normalize_restore_token(token: Option<&str>) -> Option<String> {
    token
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(String::from)
}

fn normalize_portal_stream_size(raw: Option<(i32, i32)>) -> Option<(u32, u32)> {
    raw.and_then(|(w, h)| {
        if w > 0 && h > 0 {
            Some((w as u32, h as u32))
        } else {
            None
        }
    })
}

fn build_select_sources_options(
    mode: &CaptureTargetMode,
    portal_version: u32,
    available_cursor_modes: Option<CursorMode>,
    restore_token: Option<&str>,
) -> SelectSourcesOptions {
    let mut select_opts = SelectSourcesOptions::default()
        .set_sources(source_type_for_mode(mode))
        .set_multiple(false);

    if let Some(cursor_mode) = choose_cursor_mode(available_cursor_modes, portal_version) {
        select_opts = select_opts.set_cursor_mode(cursor_mode);
    }

    if portal_supports_restore_token(portal_version) {
        select_opts = select_opts.set_persist_mode(persist_mode_for_target(mode));
        if let Some(tok) = restore_token.map(str::trim).filter(|t| !t.is_empty()) {
            select_opts = select_opts.set_restore_token(tok);
        }
    }

    select_opts
}

pub(crate) fn persist_mode_for_target(mode: &CaptureTargetMode) -> PersistMode {
    if matches!(mode, CaptureTargetMode::SingleWindow { .. }) {
        PersistMode::DoNot
    } else {
        PersistMode::ExplicitlyRevoked
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortalStage {
    Connect,
    CreateSession,
    SelectSources,
    Start,
    OpenPipeWireRemote,
}

#[derive(Debug)]
enum PortalAttemptError {
    /// User explicitly clicked Cancel in the compositor dialog; never delete a stored token or
    /// open a duplicate dialog.
    Cancelled(CoreError),
    /// Unrecoverable portal/compositor error (D-Bus unavailable, unsupported source type);
    /// never delete a stored token or retry unnecessarily.
    Fatal(CoreError),
    /// Likely stale/revoked restore token or transient selection failure; clear stale token and
    /// retry interactively once.
    TokenRecoverable(CoreError),
}

impl PortalAttemptError {
    #[inline]
    fn should_clear_token_and_retry(&self) -> bool {
        matches!(self, Self::TokenRecoverable(_))
    }

    #[inline]
    fn into_core_error(self) -> CoreError {
        match self {
            Self::Cancelled(e) | Self::Fatal(e) | Self::TokenRecoverable(e) => e,
        }
    }
}

fn is_ashpd_cancelled(err: &AshpdError) -> bool {
    matches!(
        err,
        AshpdError::Response(ResponseError::Cancelled)
            | AshpdError::Portal(PortalError::Cancelled(_))
    )
}

fn classify_portal_error(stage: PortalStage, err: AshpdError) -> PortalAttemptError {
    if is_ashpd_cancelled(&err) {
        let prefix = match stage {
            PortalStage::SelectSources => "ScreenCast SelectSources failed or cancelled",
            _ => "ScreenCast Start failed or cancelled",
        };
        return PortalAttemptError::Cancelled(CoreError::Capture(format!("{prefix}: {err}")));
    }

    if matches!(
        err,
        AshpdError::PortalNotFound(_) | AshpdError::RequiresVersion(_, _)
    ) {
        return PortalAttemptError::Fatal(CoreError::Capture(format!(
            "Wayland ScreenCast portal unavailable ({stage:?}): {err}"
        )));
    }

    match stage {
        PortalStage::Connect => PortalAttemptError::Fatal(CoreError::Capture(format!(
            "failed to connect to org.freedesktop.portal.ScreenCast over D-Bus \
             (if running inside snap, source scripts/dev-env.sh): {err}"
        ))),
        PortalStage::CreateSession => PortalAttemptError::Fatal(CoreError::Capture(format!(
            "ScreenCast CreateSession failed: {err}"
        ))),
        PortalStage::SelectSources => PortalAttemptError::TokenRecoverable(CoreError::Capture(
            format!("ScreenCast SelectSources failed: {err}"),
        )),
        PortalStage::Start => PortalAttemptError::TokenRecoverable(CoreError::Capture(format!(
            "ScreenCast Start failed or cancelled: {err}"
        ))),
        PortalStage::OpenPipeWireRemote => PortalAttemptError::TokenRecoverable(
            CoreError::Capture(format!("ScreenCast OpenPipeWireRemote failed: {err}")),
        ),
    }
}

/// Opens a Wayland `org.freedesktop.portal.ScreenCast` session via `ashpd 0.14` (`zbus/tokio`).
///
/// - Uses `PersistMode::ExplicitlyRevoked` and loads/saves `restore_token` in `token_store`
///   (defaulting to `$XDG_STATE_HOME/throwbeam/portal_restore_token` when `use_restore_token` is true).
/// - Accepts `window_id: Option<WindowIdentifier>` (`None` in `throwbeam-cli`, Wayland parent surface
///   handle in `throwbeam-gui`).
/// - If a stored `restore_token` is rejected/revoked by the compositor, automatically clears it and
///   retries once interactively (without retrying on explicit user cancellation or unsupported modes).
pub async fn open_screencast_session(
    mode: &CaptureTargetMode,
    window_id: Option<WindowIdentifier>,
    token_store: Option<&PortalRestoreTokenStore>,
) -> Result<PortalStreamHandle, CoreError> {
    // Window handles are ephemeral and users expect to pick WHICH window to share each time;
    // never reuse or persist a restore_token for SingleWindow (and unconditionally unlink any
    // stale mode-specific `portal_restore_token_window` even when `token_store` is `None`).
    if matches!(mode, CaptureTargetMode::SingleWindow { .. }) {
        if let Some(store) = token_store {
            let _ = store.clear();
        }
        if let Some(default_window_store) = PortalRestoreTokenStore::for_mode(mode) {
            let _ = default_window_store.clear();
        }
        return open_screencast_once(mode, window_id.as_ref(), None)
            .await
            .map_err(PortalAttemptError::into_core_error);
    }

    let stored_token = match token_store {
        Some(store) => store.load_zeroizing().unwrap_or(None),
        None => None,
    };

    if let Some(ref token) = stored_token {
        match open_screencast_once(mode, window_id.as_ref(), Some(token.as_str())).await {
            Ok(handle) => {
                if let (Some(store), Some(new_token)) =
                    (token_store, handle.restore_token.as_deref())
                {
                    let _ = store.save(new_token);
                }
                return Ok(handle);
            }
            Err(err) => {
                if !err.should_clear_token_and_retry() {
                    return Err(err.into_core_error());
                }
                // Stored token was likely revoked or incompatible with the requested source type;
                // clear it and fall back cleanly to an interactive portal picker once.
                if let Some(store) = token_store {
                    let _ = store.clear();
                }
            }
        }
    }

    let handle = open_screencast_once(mode, window_id.as_ref(), None)
        .await
        .map_err(PortalAttemptError::into_core_error)?;
    if let (Some(store), Some(new_token)) = (token_store, handle.restore_token.as_deref()) {
        let _ = store.save(new_token);
    }
    Ok(handle)
}

async fn open_screencast_once(
    mode: &CaptureTargetMode,
    window_id: Option<&WindowIdentifier>,
    restore_token: Option<&str>,
) -> Result<PortalStreamHandle, PortalAttemptError> {
    let proxy = Screencast::new()
        .await
        .map_err(|e| classify_portal_error(PortalStage::Connect, e))?;

    let portal_version = proxy.version();
    let available_sources = proxy.available_source_types().await.ok();
    validate_portal_source_support(mode, available_sources, portal_version)
        .map_err(PortalAttemptError::Fatal)?;

    let available_cursor_modes = if portal_version == 0 || portal_version >= 2 {
        proxy.available_cursor_modes().await.ok()
    } else {
        None
    };

    let session = Arc::new(
        proxy
            .create_session(CreateSessionOptions::default())
            .await
            .map_err(|e| classify_portal_error(PortalStage::CreateSession, e))?,
    );

    // Subscribe to `org.freedesktop.portal.Session::Closed` BEFORE `Start` so even an immediate
    // post-selection window close is buffered on the D-Bus signal stream without any race window.
    let closing_intentionally = Arc::new(AtomicBool::new(false));
    let watcher_state = Arc::new(Mutex::new(PortalCloseWatcherState::default()));
    let (sub_ready_tx, sub_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let session_bg = Arc::clone(&session);
    let closing_bg = Arc::clone(&closing_intentionally);
    let state_bg = Arc::clone(&watcher_state);
    let watcher_task = tokio::spawn(async move {
        let stream_res = session_bg.receive_closed().await;
        let _ = sub_ready_tx.send(());
        if let Ok(closed_stream) = stream_res {
            let mut pinned = std::pin::pin!(closed_stream);
            let next_item = std::future::poll_fn(|cx| {
                ashpd::zbus::export::futures_core::Stream::poll_next(pinned.as_mut(), cx)
            })
            .await;
            if next_item.is_some() {
                trigger_external_portal_close(&closing_bg, &state_bg);
            }
        }
    });
    let _ = sub_ready_rx.await;

    struct AbortTaskGuard(Option<JoinHandle<()>>, Arc<AtomicBool>);
    impl AbortTaskGuard {
        fn disarm_and_abort(&mut self) {
            if let Some(t) = self.0.take() {
                self.1.store(true, Ordering::Release);
                t.abort();
            }
        }
    }
    impl Drop for AbortTaskGuard {
        fn drop(&mut self) {
            self.disarm_and_abort();
        }
    }
    let mut task_guard = AbortTaskGuard(Some(watcher_task), Arc::clone(&closing_intentionally));

    let setup_res = async {
        let select_opts = build_select_sources_options(
            mode,
            portal_version,
            available_cursor_modes,
            restore_token,
        );

        proxy
            .select_sources(&session, select_opts)
            .await
            .and_then(|req| req.response())
            .map_err(|e| classify_portal_error(PortalStage::SelectSources, e))?;

        let response = proxy
            .start(&session, window_id, StartCastOptions::default())
            .await
            .and_then(|req| req.response())
            .map_err(|e| classify_portal_error(PortalStage::Start, e))?;

        let requested_source = source_type_for_mode(mode);
        let first_stream = response
            .streams()
            .iter()
            .find(|s| {
                s.source_type()
                    .is_some_and(|st| st.contains(requested_source))
            })
            .or_else(|| response.streams().first())
            .ok_or_else(|| {
                PortalAttemptError::TokenRecoverable(CoreError::Capture(
                    "ScreenCast portal returned zero PipeWire streams".to_string(),
                ))
            })?;

        let pw_node_id = first_stream.pipe_wire_node_id();
        if pw_node_id == 0 {
            return Err(PortalAttemptError::TokenRecoverable(CoreError::Capture(
                "ScreenCast portal returned invalid PipeWire node ID 0".to_string(),
            )));
        }

        let size = normalize_portal_stream_size(first_stream.size());
        let new_restore_token = if matches!(mode, CaptureTargetMode::SingleWindow { .. }) {
            None
        } else {
            normalize_restore_token(response.restore_token())
        };

        let pipewire_fd = proxy
            .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
            .await
            .map_err(|e| classify_portal_error(PortalStage::OpenPipeWireRemote, e))?;

        Ok((pw_node_id, pipewire_fd, size, new_restore_token))
    }
    .await;

    match setup_res {
        Ok((pw_node_id, pipewire_fd, size, new_restore_token)) => {
            let closed_watcher_task = task_guard.0.take();
            Ok(PortalStreamHandle {
                pw_node_id,
                pipewire_fd,
                size,
                restore_token: new_restore_token,
                closing_intentionally,
                watcher_state,
                closed_watcher_task,
                session: Some(session),
            })
        }
        Err(err) => {
            // Explicitly close the portal session on any setup/cancel error so compositors
            // never leak virtual monitors or screen-sharing indicators.
            task_guard.disarm_and_abort();
            let _ = session.close().await;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn test_portal_restore_token_store_save_load_clear_cycle() {
        let dir = std::env::temp_dir().join(format!(
            "throwbeam_portal_token_test_{}",
            std::process::id()
        ));
        let token_path = dir.join("throwbeam").join("portal_restore_token");
        let store = PortalRestoreTokenStore::with_path(&token_path);

        let _ = store.clear();
        assert_eq!(store.load().expect("load missing"), None);

        store
            .save("rest-tok-abc-12345")
            .expect("save restore token");
        assert_eq!(
            store.load().expect("load saved"),
            Some("rest-tok-abc-12345".to_string())
        );

        let meta = fs::metadata(&token_path).expect("token metadata");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        store.clear().expect("clear token");
        assert_eq!(store.load().expect("load after clear"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_mode_specific_restore_token_isolation_and_persist_policy() {
        let monitor_mode = CaptureTargetMode::PrimaryMonitor { connector: None };
        let window_mode = CaptureTargetMode::SingleWindow {
            window_id: 42,
            app_id: None,
            title_hint: None,
            isolate_app_audio: false,
        };
        let virtual_mode = CaptureTargetMode::VirtualExtendedDisplay {
            name: "ThrowBeam-Virtual-1".to_string(),
            width: 1920,
            height: 1080,
            refresh_hz: 60,
        };

        assert!(matches!(
            persist_mode_for_target(&window_mode),
            PersistMode::DoNot
        ));
        assert!(matches!(
            persist_mode_for_target(&monitor_mode),
            PersistMode::ExplicitlyRevoked
        ));
        assert!(matches!(
            persist_mode_for_target(&virtual_mode),
            PersistMode::ExplicitlyRevoked
        ));

        let dir = std::env::temp_dir().join(format!(
            "throwbeam_portal_mode_isolation_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let legacy_store = PortalRestoreTokenStore::with_path(dir.join("portal_restore_token"));
        let monitor_store =
            PortalRestoreTokenStore::with_path(dir.join("portal_restore_token_monitor"));
        let window_store =
            PortalRestoreTokenStore::with_path(dir.join("portal_restore_token_window"));
        let virtual_store =
            PortalRestoreTokenStore::with_path(dir.join("portal_restore_token_virtual"));

        // Legacy fallback works for PrimaryMonitor without clobbering VirtualExtendedDisplay
        legacy_store.save("legacy-mon-tok").expect("save legacy");
        assert_eq!(
            monitor_store.load().expect("fallback load"),
            Some("legacy-mon-tok".to_string())
        );
        assert_eq!(virtual_store.load().expect("virtual empty"), None);
        assert_eq!(window_store.load().expect("window empty"), None);

        // Clearing revoked PrimaryMonitor token also cleans up the legacy fallback file
        monitor_store.clear().expect("clear monitor + legacy");
        assert_eq!(monitor_store.load().expect("after clear"), None);

        // Monitor & Virtual persist independently, while SingleWindow clears its token file
        monitor_store.save("mon-tok-2").expect("save monitor");
        virtual_store.save("virt-tok-1").expect("save virtual");
        window_store
            .save("stale-win-tok")
            .expect("seed stale window token");
        assert!(window_store.has_token());
        window_store.clear().expect("clear window");
        assert!(!window_store.has_token());
        assert!(!window_store.path().exists());
        assert_eq!(
            monitor_store.load().expect("load monitor"),
            Some("mon-tok-2".to_string())
        );
        assert_eq!(
            virtual_store.load().expect("load virtual"),
            Some("virt-tok-1".to_string())
        );
        assert_eq!(window_store.load().expect("load window"), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_external_portal_close_watcher_idempotent_and_ignores_intentional_close() {
        // 1. External close fires registered callbacks once and late-registered callbacks immediately
        let closing = AtomicBool::new(false);
        let state = Mutex::new(PortalCloseWatcherState::default());
        let fires = Arc::new(AtomicUsize::new(0));

        let f1 = Arc::clone(&fires);
        state
            .lock()
            .expect("lock")
            .callbacks
            .push(Box::new(move || {
                f1.fetch_add(1, Ordering::SeqCst);
            }));

        trigger_external_portal_close(&closing, &state);
        trigger_external_portal_close(&closing, &state);
        assert_eq!(fires.load(Ordering::SeqCst), 1);
        assert!(state.lock().expect("lock").closed_externally);

        // 2. Intentional close (`PortalStreamHandle::close`) suppresses callbacks completely
        let closing_intentional = AtomicBool::new(true);
        let state_intentional = Mutex::new(PortalCloseWatcherState::default());
        let fires_intentional = Arc::new(AtomicUsize::new(0));
        let f2 = Arc::clone(&fires_intentional);
        state_intentional
            .lock()
            .expect("lock")
            .callbacks
            .push(Box::new(move || {
                f2.fetch_add(1, Ordering::SeqCst);
            }));

        trigger_external_portal_close(&closing_intentional, &state_intentional);
        assert_eq!(fires_intentional.load(Ordering::SeqCst), 0);
        assert!(!state_intentional.lock().expect("lock").closed_externally);
    }

    #[test]
    fn test_resolve_restore_token_path_prefers_xdg_then_home_then_runtime_never_tmp() {
        assert_eq!(
            resolve_restore_token_path(
                Some("/var/lib/user-state"),
                Some("/home/alice"),
                Some("/run/user/1000"),
            ),
            Some(PathBuf::from(
                "/var/lib/user-state/throwbeam/portal_restore_token"
            ))
        );

        assert_eq!(
            resolve_restore_token_path(Some("   "), Some("/home/alice"), Some("/run/user/1000"),),
            Some(PathBuf::from(
                "/home/alice/.local/state/throwbeam/portal_restore_token"
            ))
        );

        assert_eq!(
            resolve_restore_token_path(None, Some(""), Some("/run/user/1000")),
            Some(PathBuf::from(
                "/run/user/1000/throwbeam/portal_restore_token"
            ))
        );

        // Missing or blank environment variables must return None (never a predictable world-writable path).
        assert_eq!(resolve_restore_token_path(None, None, None), None);
        assert_eq!(
            resolve_restore_token_path(Some(" "), Some("\t"), Some("")),
            None
        );

        // Mode-specific stores preserve the same user-private parent directory.
        let base = PathBuf::from("/run/user/1000/throwbeam/portal_restore_token");
        let mon = PortalRestoreTokenStore::for_mode_with_base(
            base.clone(),
            &CaptureTargetMode::PrimaryMonitor { connector: None },
        );
        let win = PortalRestoreTokenStore::for_mode_with_base(
            base.clone(),
            &CaptureTargetMode::SingleWindow {
                window_id: 1,
                app_id: None,
                title_hint: None,
                isolate_app_audio: false,
            },
        );
        let virt = PortalRestoreTokenStore::for_mode_with_base(
            base,
            &CaptureTargetMode::VirtualExtendedDisplay {
                name: "ThrowBeam-Virtual-1".to_string(),
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
        );
        assert_eq!(
            mon.path(),
            Path::new("/run/user/1000/throwbeam/portal_restore_token_monitor")
        );
        assert_eq!(
            win.path(),
            Path::new("/run/user/1000/throwbeam/portal_restore_token_window")
        );
        assert_eq!(
            virt.path(),
            Path::new("/run/user/1000/throwbeam/portal_restore_token_virtual")
        );
    }

    #[test]
    fn test_portal_compositor_capability_validation_for_sway_hyprland_niri_kde_gnome() {
        let monitor = CaptureTargetMode::PrimaryMonitor { connector: None };
        let window = CaptureTargetMode::SingleWindow {
            window_id: 7,
            app_id: None,
            title_hint: None,
            isolate_app_audio: false,
        };
        let virtual_1080p30 = CaptureTargetMode::VirtualExtendedDisplay {
            name: "ThrowBeam-Virtual-1".to_string(),
            width: 1920,
            height: 1080,
            refresh_hz: 30,
        };
        let virtual_720p60 = CaptureTargetMode::VirtualExtendedDisplay {
            name: "ThrowBeam-Virtual-1".to_string(),
            width: 1280,
            height: 720,
            refresh_hz: 60,
        };

        // GNOME Mutter / KDE KWin (v4+, MONITOR | WINDOW | VIRTUAL): all modes succeed
        let full_caps = SourceType::MONITOR | SourceType::WINDOW | SourceType::VIRTUAL;
        assert!(validate_portal_source_support(&monitor, Some(full_caps), 5).is_ok());
        assert!(validate_portal_source_support(&window, Some(full_caps), 5).is_ok());
        assert!(validate_portal_source_support(&virtual_1080p30, Some(full_caps), 5).is_ok());
        assert!(validate_portal_source_support(&virtual_720p60, Some(full_caps), 5).is_ok());

        // Hyprland / niri (MONITOR | WINDOW, no VIRTUAL): Virtual Extended Display fails cleanly
        let hypr_niri_caps = SourceType::MONITOR | SourceType::WINDOW;
        assert!(validate_portal_source_support(&monitor, Some(hypr_niri_caps), 4).is_ok());
        assert!(validate_portal_source_support(&window, Some(hypr_niri_caps), 4).is_ok());
        let virt_err = validate_portal_source_support(&virtual_720p60, Some(hypr_niri_caps), 4)
            .expect_err("Hyprland/niri without VIRTUAL must return actionable error");
        let virt_msg = virt_err.to_string();
        assert!(virt_msg.contains("Virtual Extended Display"));
        assert!(virt_msg.contains("Monitor, Window"));

        // Sway / xdg-desktop-portal-wlr (MONITOR only): Window & Virtual both fail cleanly
        let sway_caps = SourceType::MONITOR;
        assert!(validate_portal_source_support(&monitor, Some(sway_caps), 3).is_ok());
        let win_err = validate_portal_source_support(&window, Some(sway_caps), 3)
            .expect_err("Sway wlr portal without WINDOW must return actionable error");
        assert!(win_err.to_string().contains("Single Window"));
        assert!(win_err.to_string().contains("Primary Monitor"));

        // Pre-v3 portal cannot host Virtual Extended Displays even if AvailableSourceTypes omitted
        let v2_err = validate_portal_source_support(&virtual_1080p30, None, 2)
            .expect_err("portal v2 must reject VirtualExtendedDisplay");
        assert!(v2_err.to_string().contains("v2"));
        assert!(v2_err.to_string().contains("v3+"));
    }

    #[test]
    fn test_portal_cursor_mode_version_and_cancel_error_classification() {
        // Cursor mode selection across portal versions and backend capabilities
        assert_eq!(choose_cursor_mode(Some(CursorMode::EMBEDDED), 1), None);
        assert_eq!(
            choose_cursor_mode(Some(CursorMode::EMBEDDED | CursorMode::HIDDEN), 4),
            Some(CursorMode::EMBEDDED)
        );
        assert_eq!(
            choose_cursor_mode(Some(CursorMode::HIDDEN | CursorMode::METADATA), 4),
            Some(CursorMode::HIDDEN)
        );
        assert_eq!(
            choose_cursor_mode(Some(CursorMode::METADATA), 4),
            Some(CursorMode::METADATA)
        );
        assert_eq!(choose_cursor_mode(None, 4), Some(CursorMode::EMBEDDED));

        // Restore token gating by ScreenCast portal interface version
        assert!(!portal_supports_restore_token(1));
        assert!(!portal_supports_restore_token(3));
        assert!(portal_supports_restore_token(4));
        assert!(portal_supports_restore_token(6));
        assert!(portal_supports_restore_token(0));

        // User cancellation must preserve exact gui `is_user_portal_cancel` substring and NOT retry
        let cancelled = classify_portal_error(
            PortalStage::Start,
            AshpdError::Response(ResponseError::Cancelled),
        );
        assert!(!cancelled.should_clear_token_and_retry());
        let cancel_msg = cancelled.into_core_error().to_string();
        assert!(
            cancel_msg.contains("ScreenCast Start failed or cancelled:")
                && cancel_msg.to_ascii_lowercase().contains("cancelled"),
            "cancel error must remain compatible with gui::engine::is_user_portal_cancel: {cancel_msg}"
        );

        // PortalError::Cancelled also must NOT clear token or retry
        let portal_cancelled = classify_portal_error(
            PortalStage::Start,
            AshpdError::Portal(PortalError::Cancelled("user dismissed".to_string())),
        );
        assert!(!portal_cancelled.should_clear_token_and_retry());

        // Non-cancel Start/SelectSources failure (e.g., revoked restore token) retries once
        let revoked = classify_portal_error(
            PortalStage::Start,
            AshpdError::Response(ResponseError::Other),
        );
        assert!(revoked.should_clear_token_and_retry());

        // CreateSession / Connect / RequiresVersion failures are fatal (never wipe valid token)
        let fatal_ver = classify_portal_error(
            PortalStage::SelectSources,
            AshpdError::RequiresVersion(4, 2),
        );
        assert!(!fatal_ver.should_clear_token_and_retry());

        // Stream size & restore token normalization
        assert_eq!(
            normalize_portal_stream_size(Some((1920, 1080))),
            Some((1920, 1080))
        );
        assert_eq!(
            normalize_portal_stream_size(Some((1280, 720))),
            Some((1280, 720))
        );
        assert_eq!(normalize_portal_stream_size(Some((0, 1080))), None);
        assert_eq!(normalize_portal_stream_size(Some((-1, 720))), None);
        assert_eq!(normalize_portal_stream_size(None), None);
        assert_eq!(normalize_restore_token(Some("  ")), None);
        assert_eq!(
            normalize_restore_token(Some(" tok-123 \n")),
            Some("tok-123".to_string())
        );

        // Exercise `build_select_sources_options` across v1/v3/v4+ portals and preset virtual modes
        for mode in [
            CaptureTargetMode::PrimaryMonitor { connector: None },
            CaptureTargetMode::SingleWindow {
                window_id: 9,
                app_id: None,
                title_hint: None,
                isolate_app_audio: false,
            },
            CaptureTargetMode::VirtualExtendedDisplay {
                name: "ThrowBeam-Virtual-1".to_string(),
                width: 1920,
                height: 1080,
                refresh_hz: 30,
            },
            CaptureTargetMode::VirtualExtendedDisplay {
                name: "ThrowBeam-Virtual-1".to_string(),
                width: 1280,
                height: 720,
                refresh_hz: 60,
            },
        ] {
            for ver in [1u32, 3, 4, 6] {
                let _opts = build_select_sources_options(
                    &mode,
                    ver,
                    Some(CursorMode::EMBEDDED | CursorMode::HIDDEN),
                    Some("tok-abc"),
                );
            }
        }
    }

    #[test]
    fn test_portal_restore_token_store_uses_random_o_excl_tmp_0700_dir_rejects_symlinks_and_bounds_size(
    ) {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "throwbeam_portal_hardening_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let tb_dir = dir.join("throwbeam");
        fs::create_dir_all(&tb_dir).expect("create throwbeam dir");
        // Seed overly permissive 0755 on throwbeam/ dir to confirm save() tightens it to 0700.
        fs::set_permissions(&tb_dir, fs::Permissions::from_mode(0o755))
            .expect("loosen throwbeam dir perms");

        let token_path = tb_dir.join("portal_restore_token_virtual");
        // Plant an attacker-predictable `.{name}.{pid}.tmp` file with 0644 perms: save() MUST
        // use an unpredictable O_EXCL random-nonce temp file and never reuse/clobber this file.
        let predictable_tmp = tb_dir.join(format!(
            ".portal_restore_token_virtual.{}.tmp",
            std::process::id()
        ));
        fs::write(&predictable_tmp, "attacker-controlled").expect("seed predictable tmp");
        fs::set_permissions(&predictable_tmp, fs::Permissions::from_mode(0o644))
            .expect("loosen predictable tmp perms");

        let store = PortalRestoreTokenStore::with_path(&token_path);
        store.save("virt-720p60-tok").expect("save token");

        let file_meta = fs::symlink_metadata(&token_path).expect("token metadata");
        assert_eq!(file_meta.permissions().mode() & 0o777, 0o600);
        let dir_meta = fs::symlink_metadata(&tb_dir).expect("throwbeam dir metadata");
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
        assert!(
            predictable_tmp.exists(),
            "save() must use an unpredictable O_EXCL nonce tmp rather than reusing predictable .<pid>.tmp"
        );
        assert_eq!(
            fs::read_to_string(&predictable_tmp).expect("read predictable tmp"),
            "attacker-controlled"
        );
        assert_eq!(
            store.load().expect("load"),
            Some("virt-720p60-tok".to_string())
        );

        // Symlink token file MUST be rejected on both load() and save().
        let sym_target = dir.join("secret_target");
        fs::write(&sym_target, "do-not-read").expect("write target");
        let sym_token = tb_dir.join("portal_restore_token_symlink");
        symlink(&sym_target, &sym_token).expect("create symlink");
        let sym_store = PortalRestoreTokenStore::with_path(&sym_token);
        assert!(sym_store.load().is_err(), "load() must reject symlink");
        assert!(
            sym_store.save("new-token").is_err(),
            "save() must reject symlink destination"
        );

        // Oversized (> 16 KiB) token file MUST be rejected on load() and save().
        let big_token_path = tb_dir.join("portal_restore_token_oversized");
        let big_payload = "x".repeat(MAX_RESTORE_TOKEN_BYTES + 64);
        fs::write(&big_token_path, &big_payload).expect("write oversized token");
        let big_store = PortalRestoreTokenStore::with_path(&big_token_path);
        assert!(
            big_store.load().is_err(),
            "load() must reject token files exceeding 16 KiB"
        );
        assert!(
            big_store.save(&big_payload).is_err(),
            "save() must reject tokens exceeding 16 KiB"
        );

        // Relative XDG/HOME/runtime paths must be ignored (fail closed).
        assert_eq!(
            resolve_restore_token_path(Some("rel/state"), Some("./home"), Some("run/user")),
            None
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
