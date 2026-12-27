// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Portal Session Guard: Lock-Screen Privacy and Idle/Sleep Inhibition via `org.freedesktop.portal.Inhibit`.
//!
//! Uses `ashpd::desktop::inhibit::InhibitProxy`, which works identically on native Linux
//! desktops (GNOME, KDE Plasma, wlroots/Hyprland/Sway portals) and inside Flatpak sandboxes
//! with **zero additional Flatpak manifest permissions**.
//!
//! Provides:
//! - [`SessionInhibitGuard`]: acquires `InhibitFlags::IDLE | InhibitFlags::SUSPEND` while video
//!   casting is active and releases cleanly on drop or explicit [`SessionInhibitGuard::release`].
//! - [`ScreenLockMonitor`]: calls `InhibitProxy::create_monitor()` and streams
//!   `receive_state_changed()`, emitting [`ScreenLockEvent::Locked`] whenever
//!   `screensaver_active()` becomes `true` or `SessionState::Ending` arrives, with graceful
//!   no-op degradation on headless or CI hosts without a desktop portal.
//! - [`probe_inhibit_portal_diagnostics`]: non-destructive portal availability probe for
//!   [`crate::doctor::DoctorReport`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ashpd::desktop::inhibit::{
    CreateMonitorOptions, InhibitFlags, InhibitOptions, InhibitProxy, SessionState,
};
use ashpd::desktop::{Request, Session};
use ashpd::WindowIdentifier;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use throwbeam_core::CoreError;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

const INHIBIT_PORTAL_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const INHIBIT_PORTAL_CALL_TIMEOUT: Duration = Duration::from_secs(3);
const SCREEN_LOCK_EVENT_CAPACITY: usize = 16;

/// Default human-readable reason shown by desktop environments when ThrowBeam inhibits sleep.
pub const DEFAULT_INHIBIT_REASON: &str = "ThrowBeam is wirelessly casting your screen";

/// Non-destructive `org.freedesktop.portal.Inhibit` availability report for `doctor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InhibitPortalDiagnostics {
    /// Whether `org.freedesktop.portal.Inhibit` responded on the session D-Bus.
    pub available: bool,
    /// Portal interface version reported by `xdg-desktop-portal` (v3+ adds `CreateMonitor`).
    pub portal_version: Option<u32>,
    /// Whether lock-screen monitoring (`CreateMonitor`) is supported by the active portal version.
    pub monitor_supported: bool,
    /// Concise human-readable status summary.
    pub detail: String,
}

/// Probes whether `org.freedesktop.portal.Inhibit` is reachable on the current session D-Bus
/// without acquiring an inhibit lock or creating a monitor session.
pub async fn probe_inhibit_portal_diagnostics() -> InhibitPortalDiagnostics {
    let probe = async {
        let proxy = match InhibitProxy::new().await {
            Ok(p) => p,
            Err(_) => {
                return InhibitPortalDiagnostics {
                    available: false,
                    portal_version: None,
                    monitor_supported: false,
                    detail: "org.freedesktop.portal.Inhibit unavailable on session D-Bus"
                        .to_string(),
                };
            }
        };
        let version = proxy.version();
        let monitor_supported = version == 0 || version >= 3;
        let detail = if monitor_supported {
            format!(
                "org.freedesktop.portal.Inhibit v{version} ready (idle/suspend inhibit + lock-screen monitor)"
            )
        } else {
            format!(
                "org.freedesktop.portal.Inhibit v{version} ready (idle/suspend inhibit; lock-screen monitor requires v3+)"
            )
        };
        InhibitPortalDiagnostics {
            available: true,
            portal_version: Some(version),
            monitor_supported,
            detail,
        }
    };

    tokio::time::timeout(INHIBIT_PORTAL_PROBE_TIMEOUT, probe)
        .await
        .unwrap_or_else(|_| InhibitPortalDiagnostics {
            available: false,
            portal_version: None,
            monitor_supported: false,
            detail: "org.freedesktop.portal.Inhibit probe timed out".to_string(),
        })
}

/// RAII guard keeping desktop idle blanking and suspend inhibited while video casting is active.
///
/// Acquires `InhibitFlags::IDLE | InhibitFlags::SUSPEND` via `org.freedesktop.portal.Inhibit`.
/// Releasing or dropping the guard closes the portal request cleanly over D-Bus.
pub struct SessionInhibitGuard {
    request: Option<Request<()>>,
}

impl SessionInhibitGuard {
    /// Acquires `IDLE | SUSPEND` inhibition via `org.freedesktop.portal.Inhibit`.
    ///
    /// Returns an error if the desktop portal is unreachable or rejects the request.
    pub async fn acquire(
        window_id: Option<&WindowIdentifier>,
        reason: &str,
    ) -> Result<Self, CoreError> {
        let effective_reason = if reason.trim().is_empty() {
            DEFAULT_INHIBIT_REASON
        } else {
            reason.trim()
        };

        let fut = async {
            let proxy = InhibitProxy::new().await.map_err(|e| {
                CoreError::Capture(format!(
                    "failed to connect to org.freedesktop.portal.Inhibit: {e}"
                ))
            })?;
            let flags = InhibitFlags::IDLE | InhibitFlags::SUSPEND;
            let opts = InhibitOptions::default().set_reason(effective_reason);
            let request = proxy.inhibit(window_id, flags, opts).await.map_err(|e| {
                CoreError::Capture(format!(
                    "org.freedesktop.portal.Inhibit request failed: {e}"
                ))
            })?;
            Ok(Self {
                request: Some(request),
            })
        };

        tokio::time::timeout(INHIBIT_PORTAL_CALL_TIMEOUT, fut)
            .await
            .map_err(|_| {
                CoreError::Capture("timed out acquiring org.freedesktop.portal.Inhibit".to_string())
            })?
    }

    /// Best-effort acquisition that degrades cleanly to a harmless no-op guard on headless,
    /// CI, or portal-less environments.
    pub async fn acquire_best_effort(window_id: Option<&WindowIdentifier>, reason: &str) -> Self {
        Self::acquire(window_id, reason)
            .await
            .unwrap_or_else(|_| Self::inactive())
    }

    /// Returns a no-op inactive guard (used when sleep inhibition is disabled in settings or
    /// unavailable on the host).
    pub const fn inactive() -> Self {
        Self { request: None }
    }

    /// Returns `true` if an active portal inhibit request is currently held.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.request.is_some()
    }

    /// Explicitly releases the portal inhibit lock over D-Bus.
    pub async fn release(mut self) {
        if let Some(request) = self.request.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), request.close()).await;
        }
    }
}

impl Drop for SessionInhibitGuard {
    fn drop(&mut self) {
        if let Some(request) = self.request.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_millis(500), request.close()).await;
                });
            }
        }
    }
}

/// Lock-screen / session-ending transition emitted by [`ScreenLockMonitor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenLockEvent {
    /// Desktop screensaver / lock screen became active, or the user session is ending.
    Locked,
    /// Desktop screensaver / lock screen deactivated and the session returned to running.
    Unlocked,
}

/// Pure state-transition classifier for `org.freedesktop.portal.Inhibit::StateChanged` updates.
///
/// Deduplicates repeated signals so [`ScreenLockEvent::Locked`] fires once on entering a locked
/// or session-ending state, and [`ScreenLockEvent::Unlocked`] fires once when returning to an
/// active unlocked session.
pub(crate) fn classify_inhibit_state(
    screensaver_active: bool,
    session_state: SessionState,
    was_locked: bool,
) -> (bool, Option<ScreenLockEvent>) {
    let now_locked = screensaver_active || matches!(session_state, SessionState::Ending);
    match (was_locked, now_locked) {
        (false, true) => (true, Some(ScreenLockEvent::Locked)),
        (true, false) => (false, Some(ScreenLockEvent::Unlocked)),
        (same, _) => (same, None),
    }
}

/// Monitors `org.freedesktop.portal.Inhibit` (`CreateMonitor` + `StateChanged`) to detect
/// desktop screen locking and session shutdown so ThrowBeam can stop mirroring immediately
/// before lock-screen notifications leak onto a shared TV.
///
/// Degrades gracefully to a clean inactive no-op monitor when `xdg-desktop-portal` or session
/// D-Bus is unavailable (e.g., headless servers or CI containers).
pub struct ScreenLockMonitor {
    active: bool,
    locked: Arc<AtomicBool>,
    events_tx: broadcast::Sender<ScreenLockEvent>,
    events_rx: broadcast::Receiver<ScreenLockEvent>,
    watcher_task: Option<JoinHandle<()>>,
    session: Option<Arc<Session<InhibitProxy>>>,
}

impl ScreenLockMonitor {
    /// Starts monitoring desktop lock-screen / session-ending events via
    /// `org.freedesktop.portal.Inhibit::CreateMonitor`.
    ///
    /// Never fails on headless/CI hosts: returns an inactive no-op monitor (`is_active() == false`)
    /// if the portal or session D-Bus is unavailable.
    pub async fn start(window_id: Option<&WindowIdentifier>) -> Self {
        let (events_tx, events_rx) = broadcast::channel(SCREEN_LOCK_EVENT_CAPACITY);
        let locked = Arc::new(AtomicBool::new(false));

        let setup = tokio::time::timeout(INHIBIT_PORTAL_CALL_TIMEOUT, async {
            let proxy = InhibitProxy::new().await?;
            // Subscribe before CreateMonitor so no immediate StateChanged signal can race ahead.
            let stream = proxy.receive_state_changed().await?;
            let session = Arc::new(
                proxy
                    .create_monitor(window_id, CreateMonitorOptions::default())
                    .await?,
            );
            Ok::<_, ashpd::Error>((proxy, session, stream))
        })
        .await;

        let Ok(Ok((proxy, session, mut stream))) = setup else {
            return Self {
                active: false,
                locked,
                events_tx,
                events_rx,
                watcher_task: None,
                session: None,
            };
        };

        let tx_bg = events_tx.clone();
        let locked_bg = Arc::clone(&locked);
        let session_bg = Arc::clone(&session);
        let watcher_task = tokio::spawn(async move {
            let mut was_locked = false;
            while let Some(state) = stream.next().await {
                let sess_state = state.session_state();
                // Never block desktop logout/shutdown when QueryEnd arrives.
                if matches!(sess_state, SessionState::QueryEnd) {
                    let _ = proxy.query_end_response(&session_bg).await;
                }
                let (next_locked, event) =
                    classify_inhibit_state(state.screensaver_active(), sess_state, was_locked);
                was_locked = next_locked;
                locked_bg.store(next_locked, Ordering::Release);
                if let Some(ev) = event {
                    let _ = tx_bg.send(ev);
                }
            }
        });

        Self {
            active: true,
            locked,
            events_tx,
            events_rx,
            watcher_task: Some(watcher_task),
            session: Some(session),
        }
    }

    /// Creates an inactive no-op monitor (useful when lock-screen privacy guard is disabled or
    /// for deterministic tests).
    pub fn inactive() -> Self {
        let (events_tx, events_rx) = broadcast::channel(SCREEN_LOCK_EVENT_CAPACITY);
        Self {
            active: false,
            locked: Arc::new(AtomicBool::new(false)),
            events_tx,
            events_rx,
            watcher_task: None,
            session: None,
        }
    }

    /// Returns `true` if the `org.freedesktop.portal.Inhibit` monitor is connected and active.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the most recently observed screen-lock / session-ending state.
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }

    /// Returns a new subscriber handle receiving future [`ScreenLockEvent`] transitions.
    pub fn subscribe(&self) -> broadcast::Receiver<ScreenLockEvent> {
        self.events_tx.subscribe()
    }

    /// Awaits the next [`ScreenLockEvent`] on the monitor's primary receiver.
    ///
    /// Returns `None` once the monitor stops or when the monitor is inactive.
    pub async fn next_event(&mut self) -> Option<ScreenLockEvent> {
        if !self.active {
            return None;
        }
        loop {
            match self.events_rx.recv().await {
                Ok(ev) => return Some(ev),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// Non-blocking poll for any queued [`ScreenLockEvent`].
    pub fn try_recv(&mut self) -> Option<ScreenLockEvent> {
        loop {
            match self.events_rx.try_recv() {
                Ok(ev) => return Some(ev),
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(
                    broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed,
                ) => return None,
            }
        }
    }

    /// Explicitly stops monitoring and closes the `org.freedesktop.portal.Inhibit` monitor session.
    pub async fn stop(mut self) {
        self.active = false;
        if let Some(task) = self.watcher_task.take() {
            task.abort();
        }
        if let Some(session) = self.session.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), session.close()).await;
        }
    }
}

impl Drop for ScreenLockMonitor {
    fn drop(&mut self) {
        self.active = false;
        if let Some(task) = self.watcher_task.take() {
            task.abort();
        }
        if let Some(session) = self.session.take() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_millis(500), session.close()).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_inhibit_state_transitions_and_deduplication() {
        // Unlocked -> unlocked stays quiet.
        assert_eq!(
            classify_inhibit_state(false, SessionState::Running, false),
            (false, None)
        );
        // QueryEnd alone does not prematurely lock unless screensaver activates or Ending arrives.
        assert_eq!(
            classify_inhibit_state(false, SessionState::QueryEnd, false),
            (false, None)
        );
        // Screensaver active triggers Locked once.
        assert_eq!(
            classify_inhibit_state(true, SessionState::Running, false),
            (true, Some(ScreenLockEvent::Locked))
        );
        // Repeated screensaver active signal is deduplicated.
        assert_eq!(
            classify_inhibit_state(true, SessionState::Running, true),
            (true, None)
        );
        // Screensaver deactivation triggers Unlocked once.
        assert_eq!(
            classify_inhibit_state(false, SessionState::Running, true),
            (false, Some(ScreenLockEvent::Unlocked))
        );
        // SessionState::Ending also triggers Locked even if screensaver_active == false.
        assert_eq!(
            classify_inhibit_state(false, SessionState::Ending, false),
            (true, Some(ScreenLockEvent::Locked))
        );
        // Staying in Ending does not duplicate Locked.
        assert_eq!(
            classify_inhibit_state(false, SessionState::Ending, true),
            (true, None)
        );
    }

    #[tokio::test]
    async fn test_inactive_guards_and_best_effort_graceful_degradation() {
        let guard = SessionInhibitGuard::inactive();
        assert!(!guard.is_active());
        guard.release().await;

        let mut monitor = ScreenLockMonitor::inactive();
        assert!(!monitor.is_active());
        assert!(!monitor.is_locked());
        assert_eq!(monitor.try_recv(), None);
        assert_eq!(monitor.next_event().await, None);
        monitor.stop().await;

        // Probing the Inhibit portal must never panic even on headless hosts without D-Bus.
        let diag = probe_inhibit_portal_diagnostics().await;
        assert!(!diag.detail.is_empty());
    }
}
