// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Wayland `xdg-desktop-portal` `ScreenCast` session management and restore-token storage.
//!
//! Uses `ashpd` to request monitor, single-window, or virtual extended display PipeWire streams
//! on Wayland compositors (such as GNOME Mutter), persists per-mode `restore_token` files with
//! `0600` permissions in user-private XDG directories, and monitors D-Bus session closure.

use std::env;
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
    StartCastOptions,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode, Session};
use ashpd::WindowIdentifier;
use throwbeam_core::{CaptureTargetMode, CoreError};
use tokio::task::JoinHandle;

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

    /// Loads a previously persisted `restore_token`, returning `None` if absent or empty.
    pub fn load(&self) -> Result<Option<String>, CoreError> {
        match fs::read_to_string(&self.path) {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(trimmed.to_string()))
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Backwards-compatible fallback for PrimaryMonitor reading legacy `portal_restore_token`
                // in the same state directory.
                if self.path.file_name().and_then(|n| n.to_str())
                    == Some("portal_restore_token_monitor")
                {
                    let legacy = self.path.with_file_name("portal_restore_token");
                    if let Ok(raw) = fs::read_to_string(&legacy) {
                        let trimmed = raw.trim();
                        if !trimmed.is_empty() {
                            return Ok(Some(trimmed.to_string()));
                        }
                    }
                }
                Ok(None)
            }
            Err(e) => Err(CoreError::Capture(format!(
                "failed to read portal restore token '{}': {e}",
                self.path.display()
            ))),
        }
    }

    /// Atomically persists `token` with `0600` permissions (write temp + rename).
    pub fn save(&self, token: &str) -> Result<(), CoreError> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return self.clear();
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = self.path.with_extension("tmp");
        {
            let mut file = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(trimmed.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &self.path)?;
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

/// Resolves the user-private `restore_token` path:
/// 1. `$XDG_STATE_HOME/throwbeam/portal_restore_token`
/// 2. `$HOME/.local/state/throwbeam/portal_restore_token`
/// 3. `$XDG_RUNTIME_DIR/throwbeam/portal_restore_token`
///
/// Returns `None` if none of those environment variables are set (never falls back to `/tmp`).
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
        return Some(
            PathBuf::from(state_home)
                .join("throwbeam")
                .join("portal_restore_token"),
        );
    }
    if let Some(home_dir) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(
            PathBuf::from(home_dir)
                .join(".local")
                .join("state")
                .join("throwbeam")
                .join("portal_restore_token"),
        );
    }
    if let Some(runtime_dir) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(
            PathBuf::from(runtime_dir)
                .join("throwbeam")
                .join("portal_restore_token"),
        );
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
        if let Some(session) = self.session.take() {
            session.close().await.map_err(|e| {
                CoreError::Capture(format!("failed to close ScreenCast portal session: {e}"))
            })?;
        }
        Ok(())
    }
}

impl Drop for PortalStreamHandle {
    fn drop(&mut self) {
        self.closing_intentionally.store(true, Ordering::Release);
        if let Some(task) = self.closed_watcher_task.take() {
            task.abort();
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

pub(crate) fn persist_mode_for_target(mode: &CaptureTargetMode) -> PersistMode {
    if matches!(mode, CaptureTargetMode::SingleWindow { .. }) {
        PersistMode::DoNot
    } else {
        PersistMode::ExplicitlyRevoked
    }
}

/// Opens a Wayland `org.freedesktop.portal.ScreenCast` session via `ashpd 0.14` (`zbus/tokio`).
///
/// - Uses `PersistMode::ExplicitlyRevoked` and loads/saves `restore_token` in `token_store`
///   (defaulting to `$XDG_STATE_HOME/throwbeam/portal_restore_token` when `use_restore_token` is true).
/// - Accepts `window_id: Option<WindowIdentifier>` (`None` in `throwbeam-cli`, Wayland parent surface
///   handle in Milestone 4 `throwbeam-gui`).
/// - If a stored `restore_token` is rejected/revoked by the compositor, automatically clears it and
///   retries once interactively.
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
        return open_screencast_once(mode, window_id.as_ref(), None).await;
    }

    let stored_token = match token_store {
        Some(store) => store.load().unwrap_or(None),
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
            Err(_) => {
                // Stored token was likely revoked or incompatible with the requested source type;
                // clear it and fall back cleanly to an interactive portal picker once.
                if let Some(store) = token_store {
                    let _ = store.clear();
                }
            }
        }
    }

    let handle = open_screencast_once(mode, window_id.as_ref(), None).await?;
    if let (Some(store), Some(new_token)) = (token_store, handle.restore_token.as_deref()) {
        let _ = store.save(new_token);
    }
    Ok(handle)
}

async fn open_screencast_once(
    mode: &CaptureTargetMode,
    window_id: Option<&WindowIdentifier>,
    restore_token: Option<&str>,
) -> Result<PortalStreamHandle, CoreError> {
    let proxy = Screencast::new().await.map_err(|e| {
        CoreError::Capture(format!(
            "failed to connect to org.freedesktop.portal.ScreenCast over D-Bus \
             (if running inside snap, source scripts/dev-env.sh): {e}"
        ))
    })?;

    let session = Arc::new(
        proxy
            .create_session(CreateSessionOptions::default())
            .await
            .map_err(|e| CoreError::Capture(format!("ScreenCast CreateSession failed: {e}")))?,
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
    impl Drop for AbortTaskGuard {
        fn drop(&mut self) {
            if let Some(t) = self.0.take() {
                self.1.store(true, Ordering::Release);
                t.abort();
            }
        }
    }
    let mut task_guard = AbortTaskGuard(Some(watcher_task), Arc::clone(&closing_intentionally));

    let persist_mode = persist_mode_for_target(mode);

    let mut select_opts = SelectSourcesOptions::default()
        .set_sources(source_type_for_mode(mode))
        .set_cursor_mode(CursorMode::EMBEDDED)
        .set_multiple(false)
        .set_persist_mode(persist_mode);

    if let Some(tok) = restore_token {
        select_opts = select_opts.set_restore_token(tok);
    }

    proxy
        .select_sources(&session, select_opts)
        .await
        .and_then(|req| req.response())
        .map_err(|e| CoreError::Capture(format!("ScreenCast SelectSources failed: {e}")))?;

    let response = proxy
        .start(&session, window_id, StartCastOptions::default())
        .await
        .and_then(|req| req.response())
        .map_err(|e| CoreError::Capture(format!("ScreenCast Start failed or cancelled: {e}")))?;

    let first_stream = response.streams().first().ok_or_else(|| {
        CoreError::Capture("ScreenCast portal returned zero PipeWire streams".to_string())
    })?;

    let pw_node_id = first_stream.pipe_wire_node_id();
    let size = first_stream.size().and_then(|(w, h)| {
        if w > 0 && h > 0 {
            Some((w as u32, h as u32))
        } else {
            None
        }
    });
    let new_restore_token = if matches!(mode, CaptureTargetMode::SingleWindow { .. }) {
        None
    } else {
        response.restore_token().map(String::from)
    };

    let pipewire_fd = proxy
        .open_pipe_wire_remote(&session, OpenPipeWireRemoteOptions::default())
        .await
        .map_err(|e| CoreError::Capture(format!("ScreenCast OpenPipeWireRemote failed: {e}")))?;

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
}
