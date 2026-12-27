// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure-Rust two-tier Linux desktop tray and Control Sheet (`throwbeam-gui`).
//!
//! Pairs a windowless `ksni` top-bar StatusNotifierItem tray daemon with an on-demand
//! `iced` (`tiny-skia` software renderer, 0 MB VRAM) ThrowBeam Control Sheet, interactive
//! PIN / Direct-IP modals, live Wayland capture-mode hot-swap, PipeWire volume control,
//! and an expandable 4 Hz Stream Diagnostics drawer.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(not(test), deny(clippy::expect_used))]

mod dialogs;
mod engine;
mod i18n;
mod inspector;
#[cfg(test)]
mod render_audit;
mod tray;

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs::DirBuilder;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use iced::futures::StreamExt;
use iced::window;
use iced::{Element, Size, Subscription, Task, Theme};
use throwbeam_core::discovery::retain_supported_receivers;
use throwbeam_core::{
    discover_receivers_async, probe_direct_ip_async_with_policy, sanitize_device_name, CoreError,
    CredentialVault, DiscoveredDevice, DiscoverySource, StreamQualityPreset,
};
use throwbeam_linux::{
    collect_doctor_report, discover_avahi_receivers, harden_process_runtime,
    is_status_notifier_watcher_available, read_autostart_state, resolve_trusted_system_binary,
    set_autostart_enabled, AutostartState, UserSettings, THROWBEAM_VIRTUAL_SINK_NAME,
};
use tokio::sync::mpsc;

use crate::dialogs::{
    evaluate_direct_ip_input, view_direct_ip_modal, view_pin_modal, DirectIpInputPolicy,
};
use crate::engine::{
    CastEngineController, EngineEvent, InspectorSnapshot, SessionPhase, StartCastRequest,
    StatusNotice,
};
use crate::i18n::Locale;
use crate::inspector::{
    throwbeam_theme, view_inspector_with_discovery, InspectorViewProps, PairedReceiverEntry,
};
use crate::tray::{
    friendly_device_name, render_throwbeam_window_icon_rgba, spawn_tray_service, CaptureModeChoice,
    DiscoveryState, ThrowBeamTray, TrayCommand,
};

const THROWBEAM_APP_ID: &str = "com.throwbeam.ThrowBeam";
const SINGLE_INSTANCE_IPC_TIMEOUT: Duration = Duration::from_millis(500);
const SINGLE_INSTANCE_MAX_LINE_BYTES: usize = 256;
const TRAY_RETRY_INTERVAL: Duration = Duration::from_secs(2);
const TRAY_RETRY_MAX_ATTEMPTS: usize = 30;

/// RAII cleanup guard owned exclusively by the primary GUI process.
/// Removes the Unix domain socket when the owning primary process exits.
struct SingleInstanceGuard {
    sock_path: PathBuf,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.sock_path).is_ok_and(|meta| meta.file_type().is_socket())
        {
            let _ = std::fs::remove_file(&self.sock_path);
        }
    }
}

struct SingleInstancePrimary {
    listener: UnixListener,
    guard: SingleInstanceGuard,
}

enum SingleInstanceAcquire {
    Primary(SingleInstancePrimary),
    ActivatedExisting,
}

enum SingleInstanceOutcome {
    Primary(SingleInstancePrimary),
    ActivatedExisting,
    Disabled,
}

fn single_instance_socket_path_from(runtime_dir: Option<&OsStr>) -> Option<PathBuf> {
    let runtime_dir = runtime_dir?;
    if runtime_dir.is_empty() || runtime_dir.to_str().is_some_and(|s| s.trim().is_empty()) {
        return None;
    }
    let dir_path = Path::new(runtime_dir);
    if !dir_path.is_absolute() {
        return None;
    }
    Some(dir_path.join("throwbeam").join("gui.sock"))
}

fn single_instance_socket_path() -> Option<PathBuf> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
    single_instance_socket_path_from(runtime_dir.as_deref())
}

fn resolve_startup_locale(
    cli_override: Option<Locale>,
    saved_language: Option<&str>,
    env_locale: Locale,
) -> Locale {
    cli_override
        .or_else(|| saved_language.and_then(Locale::from_tag))
        .unwrap_or(env_locale)
}

fn load_paired_receivers_from_vault(
    vault: &CredentialVault,
) -> (Vec<PairedReceiverEntry>, HashSet<String>) {
    let mut keys = HashSet::new();
    let mut by_canonical: BTreeMap<String, PairedReceiverEntry> = BTreeMap::new();
    for (raw_key, cred) in &vault.devices {
        let key_norm = normalize_device_id(raw_key);
        let id_norm = normalize_device_id(&cred.device_id);
        if !key_norm.is_empty() {
            keys.insert(key_norm.clone());
        }
        if !id_norm.is_empty() {
            keys.insert(id_norm.clone());
        }
        let canonical = if !id_norm.is_empty() {
            id_norm
        } else {
            key_norm.clone()
        };
        if canonical.is_empty() {
            continue;
        }
        let clean_name = sanitize_device_name(&cred.device_name);
        let display_name = if clean_name.is_empty() {
            cred.device_id.clone()
        } else {
            clean_name
        };
        let is_alias_key = raw_key.contains(':') && !is_mac_id(raw_key);
        by_canonical
            .entry(canonical)
            .and_modify(|entry| {
                if entry.endpoint_alias.is_empty() && is_alias_key {
                    entry.endpoint_alias = raw_key.clone();
                }
                if entry.display_name == entry.device_id && display_name != cred.device_id {
                    entry.display_name = display_name.clone();
                }
            })
            .or_insert_with(|| PairedReceiverEntry {
                device_id: cred.device_id.clone(),
                endpoint_alias: if is_alias_key {
                    raw_key.clone()
                } else {
                    String::new()
                },
                display_name,
            });
    }
    let mut entries: Vec<PairedReceiverEntry> = by_canonical.into_values().collect();
    entries.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.device_id.cmp(&b.device_id))
    });
    (entries, keys)
}

fn load_default_paired_receivers() -> (Vec<PairedReceiverEntry>, HashSet<String>) {
    let Ok(path) = CredentialVault::default_path_checked() else {
        return (Vec::new(), HashSet::new());
    };
    let Ok(vault) = CredentialVault::load(&path) else {
        return (Vec::new(), HashSet::new());
    };
    load_paired_receivers_from_vault(&vault)
}

type PairedReceiversState = (Vec<PairedReceiverEntry>, HashSet<String>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ForgetReceiverOutcome {
    Removed { device_name: String },
    NotFound,
    Failed { device_name: String },
}

fn forget_receiver_at(
    vault_path: &Path,
    device_id: &str,
    endpoint_alias: &str,
) -> Result<(bool, Vec<PairedReceiverEntry>, HashSet<String>), CoreError> {
    let mut vault = CredentialVault::load(vault_path)?;
    let mut removed = vault.remove_device(device_id);
    if !endpoint_alias.trim().is_empty() {
        removed |= vault.remove_device(endpoint_alias);
    }
    if removed {
        vault.save(vault_path)?;
    }
    let (entries, keys) = load_paired_receivers_from_vault(&vault);
    Ok((removed, entries, keys))
}

fn run_forget_receiver_at(
    vault_path_res: Result<PathBuf, CoreError>,
    device_id: &str,
    endpoint_alias: &str,
    device_name: &str,
) -> (ForgetReceiverOutcome, Option<PairedReceiversState>) {
    match vault_path_res {
        Ok(path) => match forget_receiver_at(&path, device_id, endpoint_alias) {
            Ok((true, entries, keys)) => (
                ForgetReceiverOutcome::Removed {
                    device_name: device_name.to_string(),
                },
                Some((entries, keys)),
            ),
            Ok((false, entries, keys)) => (ForgetReceiverOutcome::NotFound, Some((entries, keys))),
            Err(err) => {
                eprintln!("[ThrowBeam] Failed to forget receiver '{device_id}': {err}");
                let refreshed = CredentialVault::load(&path)
                    .ok()
                    .map(|v| load_paired_receivers_from_vault(&v));
                (
                    ForgetReceiverOutcome::Failed {
                        device_name: device_name.to_string(),
                    },
                    refreshed,
                )
            }
        },
        Err(err) => {
            eprintln!("[ThrowBeam] Cannot locate credential vault: {err}");
            (
                ForgetReceiverOutcome::Failed {
                    device_name: device_name.to_string(),
                },
                None,
            )
        }
    }
}

fn send_single_instance_command(
    mut stream: UnixStream,
    open_inspector: bool,
    locale_override: Option<Locale>,
) -> io::Result<bool> {
    stream.set_read_timeout(Some(SINGLE_INSTANCE_IPC_TIMEOUT))?;
    stream.set_write_timeout(Some(SINGLE_INSTANCE_IPC_TIMEOUT))?;
    let payload: String = match (open_inspector, locale_override) {
        (true, Some(loc)) => format!("SHOW_CONTROLS {}\n", loc.code()),
        (true, None) => "SHOW_CONTROLS\n".to_string(),
        (false, Some(loc)) => format!("PING {}\n", loc.code()),
        (false, None) => "PING\n".to_string(),
    };
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;

    let mut response = String::new();
    let mut reader = BufReader::new(stream).take(SINGLE_INSTANCE_MAX_LINE_BYTES as u64);
    reader.read_line(&mut response)?;
    Ok(response.trim() == "OK")
}

/// Acquires the single-instance Unix socket at `sock_path` or activates an already-running
/// ThrowBeam GUI instance listening on it.
#[cfg(test)]
fn acquire_single_instance_at(
    sock_path: &Path,
    open_inspector: bool,
) -> io::Result<SingleInstanceAcquire> {
    acquire_single_instance_at_with_locale(sock_path, open_inspector, None)
}

fn acquire_single_instance_at_with_locale(
    sock_path: &Path,
    open_inspector: bool,
    locale_override: Option<Locale>,
) -> io::Result<SingleInstanceAcquire> {
    // Create and enforce 0700 on parent `throwbeam/` directory BEFORE connecting or binding,
    // refusing symlink parent directories.
    if let Some(parent) = sock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to use symlink parent directory for single-instance IPC socket",
                ));
            }
        }
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }

    match UnixStream::connect(sock_path) {
        Ok(stream) => {
            if send_single_instance_command(stream, open_inspector, locale_override)? {
                return Ok(SingleInstanceAcquire::ActivatedExisting);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "existing ThrowBeam instance did not acknowledge activation",
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
            match std::fs::symlink_metadata(sock_path) {
                Ok(meta) => {
                    if !meta.file_type().is_socket() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "refusing to remove non-socket entry at single-instance IPC path",
                        ));
                    }
                    match std::fs::remove_file(sock_path) {
                        Ok(()) => {}
                        Err(rm_err) if rm_err.kind() == io::ErrorKind::NotFound => {}
                        Err(rm_err) => return Err(rm_err),
                    }
                }
                Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {}
                Err(meta_err) => return Err(meta_err),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // Guard against dangling symlinks at sock_path (`connect` returns ENOENT on dangling symlinks).
            match std::fs::symlink_metadata(sock_path) {
                Ok(meta) if !meta.file_type().is_socket() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "refusing to bind over non-socket entry at single-instance IPC path",
                    ));
                }
                Ok(_) => match std::fs::remove_file(sock_path) {
                    Ok(()) => {}
                    Err(rm_err) if rm_err.kind() == io::ErrorKind::NotFound => {}
                    Err(rm_err) => return Err(rm_err),
                },
                Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {}
                Err(meta_err) => return Err(meta_err),
            }
        }
        Err(err) => return Err(err),
    }

    let listener = match UnixListener::bind(sock_path) {
        Ok(listener) => listener,
        Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
            let stream = UnixStream::connect(sock_path)?;
            if send_single_instance_command(stream, open_inspector, locale_override)? {
                return Ok(SingleInstanceAcquire::ActivatedExisting);
            }
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    let guard = SingleInstanceGuard {
        sock_path: sock_path.to_path_buf(),
    };
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(SingleInstanceAcquire::Primary(SingleInstancePrimary {
        listener,
        guard,
    }))
}

fn acquire_single_instance(
    open_inspector: bool,
    locale_override: Option<Locale>,
) -> SingleInstanceOutcome {
    let Some(sock_path) = single_instance_socket_path() else {
        return SingleInstanceOutcome::Disabled;
    };
    match acquire_single_instance_at_with_locale(&sock_path, open_inspector, locale_override) {
        Ok(SingleInstanceAcquire::Primary(primary)) => SingleInstanceOutcome::Primary(primary),
        Ok(SingleInstanceAcquire::ActivatedExisting) => SingleInstanceOutcome::ActivatedExisting,
        Err(err) => {
            eprintln!(
                "[ThrowBeam] Single-instance IPC unavailable ({err}); continuing standalone."
            );
            SingleInstanceOutcome::Disabled
        }
    }
}

fn handle_single_instance_client(
    mut stream: UnixStream,
    tray_tx: &mpsc::UnboundedSender<TrayCommand>,
) -> bool {
    let _ = stream.set_read_timeout(Some(SINGLE_INSTANCE_IPC_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SINGLE_INSTANCE_IPC_TIMEOUT));

    let mut line = String::new();
    {
        let mut reader = BufReader::new(&stream).take(SINGLE_INSTANCE_MAX_LINE_BYTES as u64);
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return !tray_tx.is_closed(),
            Ok(_) => {}
        }
    }

    let mut tokens = line.split_whitespace();
    let command = tokens.next().unwrap_or("");
    if let Some(locale_tok) = tokens.next() {
        if let Some(loc) = Locale::from_tag(locale_tok) {
            if tray_tx.send(TrayCommand::SetLocale(loc)).is_err() {
                return false;
            }
        }
    }
    if command == "SHOW_CONTROLS" {
        if tray_tx
            .send(TrayCommand::OpenInspector { xdg_token: None })
            .is_err()
        {
            return false;
        }
    } else if tray_tx.is_closed() {
        return false;
    }

    let _ = stream.write_all(b"OK\n");
    let _ = stream.flush();
    true
}

fn spawn_single_instance_ipc_listener(
    listener: UnixListener,
    tray_tx: mpsc::UnboundedSender<TrayCommand>,
) {
    let _ = std::thread::Builder::new()
        .name("throwbeam-ipc".into())
        .spawn(move || {
            for incoming in listener.incoming() {
                match incoming {
                    Ok(stream) => {
                        if !handle_single_instance_client(stream, &tray_tx) {
                            break;
                        }
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
        });
}

fn throwbeam_window_icon() -> Option<window::Icon> {
    static ICON: OnceLock<Option<window::Icon>> = OnceLock::new();
    ICON.get_or_init(|| {
        let rgba = render_throwbeam_window_icon_rgba(64);
        window::icon::from_rgba(rgba, 64, 64).ok()
    })
    .clone()
}

fn throwbeam_window_settings(size: Size, min_size: Size) -> window::Settings {
    window::Settings {
        size,
        min_size: Some(min_size),
        resizable: true,
        icon: throwbeam_window_icon(),
        platform_specific: window::settings::PlatformSpecific {
            application_id: THROWBEAM_APP_ID.to_string(),
            ..window::settings::PlatformSpecific::default()
        },
        ..window::Settings::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WindowKind {
    Inspector,
    PinModal { device_name: String },
    DirectIpModal,
}

#[derive(Clone)]
struct TrayHandle(Arc<ksni::Handle<ThrowBeamTray>>);

impl std::fmt::Debug for TrayHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrayHandle(..)")
    }
}

/// Active audio output target for volume polling and writes:
/// - `PipeWireNode(id)`: exact PipeWire global `node.id` of `throwbeam_virtual_sink` when streaming
///   (using `id` for `wpctl` and `THROWBEAM_VIRTUAL_SINK_NAME` for `pactl`).
/// - `DefaultSink`: host default output sink when idle (`@DEFAULT_AUDIO_SINK@` / `@DEFAULT_SINK@`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VolumeTarget {
    DefaultSink,
    PipeWireNode(u32),
}

impl VolumeTarget {
    fn wpctl_target_arg(self) -> String {
        match self {
            Self::DefaultSink => "@DEFAULT_AUDIO_SINK@".to_string(),
            Self::PipeWireNode(id) => id.to_string(),
        }
    }

    fn pactl_target_arg(self) -> &'static str {
        match self {
            Self::DefaultSink => "@DEFAULT_SINK@",
            Self::PipeWireNode(_) => THROWBEAM_VIRTUAL_SINK_NAME,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum PendingVolumeAction {
    /// Explicit scalar volume write (`0.000..=1.000`) from the slider or max-volume button.
    /// Always unmutes the target sink and writes the exact scalar so dragging to `0.0` sets
    /// genuine `0%` volume in PipeWire/PulseAudio instead of leaving a loud scalar hidden behind `[MUTED]`.
    SetScalar { level: f32 },
    /// Explicit mute-toggle action from the speaker endpoint icon.
    SetMute {
        muted: bool,
        restore_level: Option<f32>,
    },
}

impl PendingVolumeAction {
    fn wpctl_commands(self, target: VolumeTarget) -> Vec<Vec<String>> {
        let tgt = target.wpctl_target_arg();
        match self {
            Self::SetScalar { level } => {
                let formatted = format!("{:.3}", level.clamp(0.0, 1.0));
                vec![
                    vec!["set-mute".to_string(), tgt.clone(), "0".to_string()],
                    vec!["set-volume".to_string(), tgt, formatted],
                ]
            }
            Self::SetMute {
                muted,
                restore_level,
            } => {
                let mut cmds = vec![vec![
                    "set-mute".to_string(),
                    tgt.clone(),
                    if muted { "1" } else { "0" }.to_string(),
                ]];
                if !muted {
                    if let Some(lvl) = restore_level {
                        cmds.push(vec![
                            "set-volume".to_string(),
                            tgt,
                            format!("{:.3}", lvl.clamp(0.0, 1.0)),
                        ]);
                    }
                }
                cmds
            }
        }
    }

    fn pactl_commands(self, target: VolumeTarget) -> Vec<Vec<String>> {
        let tgt = target.pactl_target_arg().to_string();
        match self {
            Self::SetScalar { level } => {
                let pct = format!("{}%", (level.clamp(0.0, 1.0) * 100.0).round() as u32);
                vec![
                    vec!["set-sink-mute".to_string(), tgt.clone(), "0".to_string()],
                    vec!["set-sink-volume".to_string(), tgt, pct],
                ]
            }
            Self::SetMute {
                muted,
                restore_level,
            } => {
                let mut cmds = vec![vec![
                    "set-sink-mute".to_string(),
                    tgt.clone(),
                    if muted { "1" } else { "0" }.to_string(),
                ]];
                if !muted {
                    if let Some(lvl) = restore_level {
                        let pct = format!("{}%", (lvl.clamp(0.0, 1.0) * 100.0).round() as u32);
                        cmds.push(vec!["set-sink-volume".to_string(), tgt, pct]);
                    }
                }
                cmds
            }
        }
    }
}

#[derive(Debug, Clone)]
enum Message {
    BootCompleted {
        tray_available: bool,
        tray_handle: Option<TrayHandle>,
    },
    TrayRetryCompleted(Option<TrayHandle>),
    Tray(TrayCommand),
    Engine(EngineEvent),
    DiscoveryUpdated(Result<Vec<DiscoveredDevice>, String>),
    InspectorTick,
    WindowClosed(window::Id),
    SelectCaptureMode(CaptureModeChoice),
    SelectQualityPreset(StreamQualityPreset),
    ToggleDiagnostics,
    SetAutostart(bool),
    AutostartUpdated(Result<AutostartState, String>),
    SetRequireVerifiedPairing(bool),
    SetStopMirrorOnScreenLock(bool),
    SetInhibitSleepWhileCasting(bool),
    SetShareNowPlaying(bool),
    ForgetReceiver {
        device_id: String,
        endpoint_alias: String,
        device_name: String,
    },
    ReceiverForgetCompleted {
        outcome: ForgetReceiverOutcome,
        paired_state: Option<PairedReceiversState>,
    },
    PairedReceiversLoaded(Vec<PairedReceiverEntry>, HashSet<String>),
    VolumeChanged(f32),
    ToggleVolumeMute,
    MaxVolumeRequested,
    VolumePolled(VolumeTarget, Option<(f32, bool)>),
    VolumeApplied,
    PinInputChanged(String),
    PinSubmitted,
    PinCancelled,
    DirectIpInputChanged(String),
    DirectIpAllowNonLanToggled(bool),
    DirectIpSubmitted,
    DirectIpProbeResult(Result<DiscoveredDevice, DirectIpProbeError>),
    DirectIpCancelled,
    CopyDoctorBundleRequested,
    DoctorBundleReady(String),
    QuitFinished,
    NoOp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DirectIpProbeError {
    CloudMetadata,
    InvalidScope,
    NonLanConfirmationRequired,
    Other(String),
}

/// Parses `LC_ALL=C wpctl get-volume <ID>` output (e.g. `"Volume: 0.72"` or
/// `"Volume: 0.45 [MUTED]"`), clamping the scalar into `0.0..=1.0`.
fn parse_wpctl_volume(raw: &str) -> Option<(f32, bool)> {
    let line = raw.lines().find(|l| l.contains("Volume:"))?;
    let after = line.split_once("Volume:")?.1.trim();
    let muted = after.contains("[MUTED]");
    let num_token = after.split_whitespace().next()?;
    let val: f32 = num_token.parse().ok()?;
    if !val.is_finite() {
        return None;
    }
    Some((val.clamp(0.0, 1.0), muted))
}

/// Parses `LC_ALL=C pactl get-sink-volume <SINK>` output (e.g.
/// `"Volume: front-left: 47186 /  72% / -8.55 dB,   front-right: 47186 /  72% / -8.55 dB"`),
/// preferring exact `pa_volume_t` (`65536 == 100%`) when present and falling back to `<N>%`.
fn parse_pactl_volume(raw: &str) -> Option<f32> {
    let line = raw.lines().find(|l| l.contains("Volume:"))?;
    let after = line.split_once("Volume:")?.1;
    let mut parsed_any = false;
    let mut max_vol = 0.0_f32;

    for channel_seg in after.split(',') {
        let mut slash_parts = channel_seg.split('/');
        let first = slash_parts.next().unwrap_or("");
        let second = slash_parts.next();

        let chan_vol = if second.is_some_and(|s| s.contains('%')) {
            first
                .split_whitespace()
                .last()
                .and_then(|tok| tok.parse::<u64>().ok())
                .map(|steps| (steps as f32 / 65_536.0).clamp(0.0, 1.0))
                .or_else(|| {
                    second.and_then(|s| {
                        let pct_tok = s.split_whitespace().find(|t| t.ends_with('%'))?;
                        let pct: f32 = pct_tok.trim_end_matches('%').parse().ok()?;
                        pct.is_finite().then(|| (pct / 100.0).clamp(0.0, 1.0))
                    })
                })
        } else {
            channel_seg
                .split_whitespace()
                .find(|t| t.ends_with('%'))
                .and_then(|tok| tok.trim_end_matches('%').parse::<f32>().ok())
                .filter(|v| v.is_finite())
                .map(|pct| (pct / 100.0).clamp(0.0, 1.0))
        };

        if let Some(v) = chan_vol {
            parsed_any = true;
            max_vol = max_vol.max(v);
        }
    }

    parsed_any.then_some(max_vol)
}

/// Parses `LC_ALL=C pactl get-sink-mute <SINK>` output (e.g. `"Mute: no"` or `"Mute: yes"`).
fn parse_pactl_mute(raw: &str) -> Option<bool> {
    let line = raw.lines().find(|l| l.contains("Mute:"))?;
    let tok = line.split_once("Mute:")?.1.split_whitespace().next()?;
    if tok.eq_ignore_ascii_case("yes") || tok.eq_ignore_ascii_case("true") || tok == "1" {
        Some(true)
    } else if tok.eq_ignore_ascii_case("no") || tok.eq_ignore_ascii_case("false") || tok == "0" {
        Some(false)
    } else {
        None
    }
}

/// Runs an audio control CLI (`wpctl` or `pactl`) resolved through trusted system binary paths
/// with `LC_ALL=C` and a strict wall-clock timeout so a stalled audio daemon can never block
/// background worker threads or leak subprocesses.
fn run_audio_cli_sync_bounded(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let resolved = resolve_trusted_system_binary(program);
    let mut child = Command::new(&resolved)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let out = child.wait_with_output().ok()?;
                return String::from_utf8(out.stdout).ok();
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(8));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Polls volume & mute state for `target` via `wpctl` first, falling back to `pactl` if `wpctl` is
/// unavailable or has not yet indexed `target`. Never crosses between `PipeWireNode` and
/// `DefaultSink` so local speaker mute/volume never contaminates the ThrowBeam virtual sink slider.
fn poll_volume_with_runner(
    target: VolumeTarget,
    mut run_cmd: impl FnMut(&str, &[&str]) -> Option<String>,
) -> Option<(f32, bool)> {
    let wp_tgt = target.wpctl_target_arg();
    if let Some(out) = run_cmd("wpctl", &["get-volume", wp_tgt.as_str()]) {
        if let Some(parsed) = parse_wpctl_volume(&out) {
            return Some(parsed);
        }
    }
    let pa_tgt = target.pactl_target_arg();
    let vol_out = run_cmd("pactl", &["get-sink-volume", pa_tgt])?;
    let lvl = parse_pactl_volume(&vol_out)?;
    let mute_out = run_cmd("pactl", &["get-sink-mute", pa_tgt])?;
    let muted = parse_pactl_mute(&mute_out)?;
    Some((lvl, muted))
}

/// Applies `action` to `target` via `wpctl` first, falling back to `pactl` if `wpctl` is
/// unavailable or has not yet indexed `target`. Never falls back from `PipeWireNode` to
/// `DefaultSink` so an in-flight ThrowBeam volume change during teardown never mutates local speakers.
fn apply_volume_with_runner(
    action: PendingVolumeAction,
    target: VolumeTarget,
    mut run_cmd: impl FnMut(&str, &[&str]) -> Option<String>,
) -> bool {
    let run_seq = |prog: &str,
                   cmds: Vec<Vec<String>>,
                   run: &mut dyn FnMut(&str, &[&str]) -> Option<String>|
     -> bool {
        for cmd in cmds {
            let arg_refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
            if run(prog, &arg_refs).is_none() {
                return false;
            }
        }
        true
    };

    if run_seq("wpctl", action.wpctl_commands(target), &mut run_cmd) {
        return true;
    }
    run_seq("pactl", action.pactl_commands(target), &mut run_cmd)
}

const DISCOVERY_TIMEOUT: Duration = Duration::from_millis(2200);
const DISCOVERY_OPEN_COOLDOWN: Duration = Duration::from_secs(3);
const MAX_MISSED_DISCOVERY_SWEEPS: u8 = 2;

fn is_mac_id(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.len() == 17 {
        let mut count = 0usize;
        let all_hex_pairs = trimmed.split(':').all(|p| {
            count += 1;
            p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())
        });
        if all_hex_pairs && count == 6 {
            return !trimmed.eq_ignore_ascii_case("00:00:00:00:00:00");
        }
    }
    if trimmed.len() == 12 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return trimmed != "000000000000";
    }
    false
}

fn normalize_device_id(id: &str) -> String {
    let trimmed = id.trim();
    if trimmed.len() == 12 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let upper = trimmed.to_ascii_uppercase();
        return format!(
            "{}:{}:{}:{}:{}:{}",
            &upper[0..2],
            &upper[2..4],
            &upper[4..6],
            &upper[6..8],
            &upper[8..10],
            &upper[10..12]
        );
    }
    trimmed.to_ascii_uppercase()
}

fn devices_match(a: &DiscoveredDevice, b: &DiscoveredDevice) -> bool {
    let a_id = normalize_device_id(&a.id);
    let b_id = normalize_device_id(&b.id);
    let id_match = !a_id.is_empty() && a_id != "00:00:00:00:00:00" && a_id == b_id;
    id_match || (a.ip == b.ip && a.port == b.port)
}

fn is_weak_device_name(name: &str, id: &str, ip: IpAddr) -> bool {
    let t = name.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("Wireless Display")
        || t.eq_ignore_ascii_case("Unknown")
        || t.eq_ignore_ascii_case(id.trim())
        || t == ip.to_string()
        || t.trim_matches('.')
            .eq_ignore_ascii_case("_airplay._tcp.local")
        || t.trim_matches('.').eq_ignore_ascii_case("_raop._tcp.local")
}

fn ip_preference_rank(ip: IpAddr) -> u8 {
    if ip.is_unspecified() {
        0
    } else {
        match ip {
            IpAddr::V4(_) => 3,
            IpAddr::V6(v6) => {
                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    1
                } else {
                    2
                }
            }
        }
    }
}

/// Merges fields from `src` into `dst`, keeping the richer `id`, `name`, `host_name`, IPv4
/// address, screen-mirroring port, `model`, `features`, and pairing metadata without letting
/// `DiscoveredDevice::merge_from` overwrite fresher `dst` identity/endpoint fields from `src`.
fn merge_richer_device(dst: &mut DiscoveredDevice, src: &DiscoveredDevice) {
    let chosen_id = if !is_mac_id(&dst.id) && is_mac_id(&src.id) {
        normalize_device_id(&src.id)
    } else if is_mac_id(&dst.id) {
        normalize_device_id(&dst.id)
    } else {
        dst.id.clone()
    };

    let dst_weak_name = is_weak_device_name(&dst.name, &chosen_id, dst.ip)
        || (dst.name.contains('@') && !src.name.contains('@'))
        || (dst.name.trim_end_matches('.').ends_with(".local")
            && !src.name.trim_end_matches('.').ends_with(".local"));
    let chosen_name = if dst_weak_name && !is_weak_device_name(&src.name, &src.id, src.ip) {
        src.name.clone()
    } else {
        dst.name.clone()
    };

    let chosen_host_name = if (dst.host_name.trim().is_empty() || dst.host_name.trim() == ".local")
        && !src.host_name.trim().is_empty()
        && src.host_name.trim() != ".local"
    {
        src.host_name.clone()
    } else {
        dst.host_name.clone()
    };

    let chosen_ip = if ip_preference_rank(src.ip) > ip_preference_rank(dst.ip) {
        src.ip
    } else {
        dst.ip
    };

    let chosen_port = if (dst.port == 0 && src.port != 0)
        || (!dst.can_screen_mirror() && src.can_screen_mirror() && src.port != 0)
        || (dst.port == 5000 && src.port == 7000)
    {
        src.port
    } else {
        dst.port
    };

    dst.merge_from(src);
    dst.id = chosen_id;
    dst.name = chosen_name;
    dst.host_name = chosen_host_name;
    dst.ip = chosen_ip;
    dst.port = chosen_port;
}

fn merge_into_device_list(list: &mut Vec<DiscoveredDevice>, mut dev: DiscoveredDevice) {
    if is_mac_id(&dev.id) {
        dev.id = normalize_device_id(&dev.id);
    }
    if let Some(existing) = list.iter_mut().find(|d| devices_match(d, &dev)) {
        merge_richer_device(existing, &dev);
    } else {
        list.push(dev);
    }
}

/// Combines concurrent native mDNS and Linux Avahi discovery results cleanly.
///
/// Matches devices by normalized `id` or `(ip, port)`, keeps the richer capability/identity
/// fields, filters to supported non-macOS screen receivers, and surfaces an error ONLY when
/// both backends fail.
fn combine_discovery_backends(
    mdns_res: Result<Vec<DiscoveredDevice>, CoreError>,
    avahi_res: Result<Vec<DiscoveredDevice>, CoreError>,
) -> Result<Vec<DiscoveredDevice>, String> {
    let mut merged = match (mdns_res, avahi_res) {
        (Ok(mdns), Ok(avahi)) => {
            let mut acc = Vec::with_capacity(avahi.len() + mdns.len());
            for dev in avahi.into_iter().chain(mdns) {
                merge_into_device_list(&mut acc, dev);
            }
            acc
        }
        (Ok(mdns), Err(_)) => {
            let mut acc = Vec::with_capacity(mdns.len());
            for dev in mdns {
                merge_into_device_list(&mut acc, dev);
            }
            acc
        }
        (Err(_), Ok(avahi)) => {
            let mut acc = Vec::with_capacity(avahi.len());
            for dev in avahi {
                merge_into_device_list(&mut acc, dev);
            }
            acc
        }
        (Err(e_mdns), Err(e_avahi)) => {
            return Err(format!("mDNS: {e_mdns}; Avahi: {e_avahi}"));
        }
    };
    retain_supported_receivers(&mut merged);
    Ok(merged)
}

/// Merges a freshly discovered receiver list with existing devices while:
/// - immediately excluding and evicting unsupported macOS receivers,
/// - retaining both screen-mirroring TVs and audio-only speakers,
/// - always retaining Direct-IP and currently active casting receivers, and
/// - requiring [`MAX_MISSED_DISCOVERY_SWEEPS`] consecutive missed sweeps before evicting an idle
///   mDNS/Avahi receiver (protecting against RFC 6762 §6.2 1–2 s multicast rate-limiting).
fn merge_discovered_devices_with_misses(
    existing: &[DiscoveredDevice],
    missed_sweeps: &mut BTreeMap<String, u8>,
    fresh_devices: Vec<DiscoveredDevice>,
    active_device_id: Option<&str>,
) -> Vec<DiscoveredDevice> {
    let mut merged: Vec<DiscoveredDevice> = Vec::with_capacity(fresh_devices.len());
    for dev in fresh_devices {
        merge_into_device_list(&mut merged, dev);
    }
    retain_supported_receivers(&mut merged);

    let active_norm = active_device_id.map(normalize_device_id);

    for fresh in &mut merged {
        missed_sweeps.remove(&normalize_device_id(&fresh.id));
        if let Some(prev) = existing
            .iter()
            .find(|p| p.is_supported_receiver() && devices_match(p, fresh))
        {
            missed_sweeps.remove(&normalize_device_id(&prev.id));
            merge_richer_device(fresh, prev);
        }
    }

    for prev in existing {
        let prev_key = normalize_device_id(&prev.id);
        if !prev.is_supported_receiver() {
            missed_sweeps.remove(&prev_key);
            continue;
        }
        if merged.iter().any(|d| devices_match(d, prev)) {
            continue;
        }
        let is_pinned = prev.discovery_source == DiscoverySource::DirectIpGetInfo
            || active_norm.as_deref() == Some(prev_key.as_str());
        if is_pinned {
            missed_sweeps.remove(&prev_key);
            merged.push(prev.clone());
        } else {
            let misses = missed_sweeps.entry(prev_key.clone()).or_insert(0);
            *misses = misses.saturating_add(1);
            if *misses < MAX_MISSED_DISCOVERY_SWEEPS {
                merged.push(prev.clone());
            } else {
                missed_sweeps.remove(&prev_key);
            }
        }
    }

    missed_sweeps
        .retain(|k, count| *count > 0 && merged.iter().any(|d| normalize_device_id(&d.id) == *k));
    merged
}

#[cfg(test)]
fn merge_discovered_devices(
    existing: &[DiscoveredDevice],
    fresh_mdns: Vec<DiscoveredDevice>,
    active_device_id: Option<&str>,
) -> Vec<DiscoveredDevice> {
    let mut misses = BTreeMap::new();
    merge_discovered_devices_with_misses(existing, &mut misses, fresh_mdns, active_device_id)
}

/// Upserts a Direct-IP probed receiver into `devices` (updating in place if normalized `id` or
/// `(ip, port)` already exists).
fn upsert_device(devices: &mut Vec<DiscoveredDevice>, mut dev: DiscoveredDevice) {
    if is_mac_id(&dev.id) {
        dev.id = normalize_device_id(&dev.id);
    }
    if let Some(slot) = devices.iter_mut().find(|d| devices_match(d, &dev)) {
        *slot = dev;
    } else {
        devices.push(dev);
    }
}

/// Number of `250 ms` `InspectorTick` intervals (`8 * 250 ms = 2.0 s`) between background
/// `wpctl get-volume` syncs while the ThrowBeam sheet window is open.
const VOLUME_POLL_EVERY_TICKS: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DoctorCopyState {
    Collecting,
    Copied,
}

/// Bounded background tray attachment retry helper for early desktop login (`--background`).
///
/// Retries every `interval` up to `max_attempts` times until `check_watcher` succeeds and
/// `spawn_tray` attaches cleanly, stopping immediately if `quit_rx` signals shutdown.
async fn retry_attach_tray_with<CheckFut, SpawnFut, H>(
    interval: Duration,
    max_attempts: usize,
    mut quit_rx: tokio::sync::watch::Receiver<bool>,
    mut check_watcher: impl FnMut() -> CheckFut,
    mut spawn_tray: impl FnMut() -> SpawnFut,
) -> Option<H>
where
    CheckFut: std::future::Future<Output = bool>,
    SpawnFut: std::future::Future<Output = Result<H, String>>,
{
    for _ in 0..max_attempts {
        if *quit_rx.borrow() {
            return None;
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            changed = quit_rx.changed() => {
                if changed.is_err() || *quit_rx.borrow() {
                    return None;
                }
            }
        }
        if *quit_rx.borrow() {
            return None;
        }
        if check_watcher().await {
            if let Ok(handle) = spawn_tray().await {
                return Some(handle);
            }
        }
    }
    None
}

struct ThrowBeamApp {
    locale: Locale,
    windows: BTreeMap<window::Id, WindowKind>,
    tray_available: bool,
    tray_handle: Option<TrayHandle>,
    tray_retry_active: bool,
    tray_cmd_tx: mpsc::UnboundedSender<TrayCommand>,
    quit_tx: tokio::sync::watch::Sender<bool>,
    tray_sync_seq: u64,
    tray_applied_seq: Arc<AtomicU64>,
    tray_update_lock: Arc<tokio::sync::Mutex<()>>,
    settings: UserSettings,
    settings_save_seq: u64,
    settings_applied_seq: Arc<AtomicU64>,
    settings_save_lock: Arc<tokio::sync::Mutex<()>>,
    engine: Arc<CastEngineController>,
    active_device: Option<DiscoveredDevice>,
    discovered_devices: Vec<DiscoveredDevice>,
    paired_receivers: Vec<PairedReceiverEntry>,
    paired_device_keys: HashSet<String>,
    discovery_state: DiscoveryState,
    discovery_in_flight: bool,
    last_discovery_started: Option<Instant>,
    last_discovery_completed: Option<Instant>,
    missed_discovery_sweeps: BTreeMap<String, u8>,
    snapshot: InspectorSnapshot,
    preferred_mode: CaptureModeChoice,
    quality_preset: StreamQualityPreset,
    diagnostics_expanded: bool,
    autostart_enabled: bool,
    autostart_busy: bool,
    autostart_error: Option<String>,
    volume_level: f32,
    last_audible_volume: f32,
    volume_muted: bool,
    volume_tick_counter: u8,
    volume_poll_in_flight: bool,
    volume_apply_in_flight: Option<VolumeTarget>,
    pending_volume_action: Option<(VolumeTarget, PendingVolumeAction)>,
    volume_user_hold: Option<(VolumeTarget, Instant)>,
    pin_input: String,
    pin_error_missing_digits: bool,
    direct_ip_input: String,
    direct_ip_busy: bool,
    direct_ip_allow_non_lan: bool,
    direct_ip_requires_non_lan_confirm: bool,
    direct_ip_error: Option<String>,
    doctor_copy_status: Option<DoctorCopyState>,
    quitting: bool,
    tray_rx_slot: Arc<Mutex<Option<mpsc::UnboundedReceiver<TrayCommand>>>>,
    engine_rx_slot: Arc<Mutex<Option<mpsc::UnboundedReceiver<EngineEvent>>>>,
    open_inspector_on_boot: bool,
    start_in_background: bool,
}

impl ThrowBeamApp {
    #[allow(clippy::too_many_arguments)]
    fn boot_with_flags(
        open_inspector_on_boot: bool,
        start_in_background: bool,
        locale: Locale,
        initial_autostart_enabled: bool,
        initial_settings: UserSettings,
        initial_paired_receivers: Vec<PairedReceiverEntry>,
        initial_paired_keys: HashSet<String>,
        ipc_listener: Option<UnixListener>,
    ) -> (Self, Task<Message>) {
        let (tray_cmd_tx, tray_cmd_rx) = mpsc::unbounded_channel();
        if let Some(listener) = ipc_listener {
            spawn_single_instance_ipc_listener(listener, tray_cmd_tx.clone());
        }
        let (quit_tx, _quit_rx) = tokio::sync::watch::channel(false);
        let (engine_ev_tx, engine_ev_rx) = mpsc::unbounded_channel();
        let engine = Arc::new(CastEngineController::new(engine_ev_tx));
        let boot_tray_tx = tray_cmd_tx.clone();
        let initial_quality = initial_settings
            .default_quality
            .unwrap_or(StreamQualityPreset::Auto);

        let mut app = Self {
            locale,
            windows: BTreeMap::new(),
            tray_available: false,
            tray_handle: None,
            tray_retry_active: false,
            tray_cmd_tx,
            quit_tx,
            tray_sync_seq: 0,
            tray_applied_seq: Arc::new(AtomicU64::new(0)),
            tray_update_lock: Arc::new(tokio::sync::Mutex::new(())),
            settings: initial_settings,
            settings_save_seq: 0,
            settings_applied_seq: Arc::new(AtomicU64::new(0)),
            settings_save_lock: Arc::new(tokio::sync::Mutex::new(())),
            engine,
            active_device: None,
            discovered_devices: Vec::new(),
            paired_receivers: initial_paired_receivers,
            paired_device_keys: initial_paired_keys,
            discovery_state: DiscoveryState::Scanning,
            discovery_in_flight: false,
            last_discovery_started: None,
            last_discovery_completed: None,
            missed_discovery_sweeps: BTreeMap::new(),
            snapshot: InspectorSnapshot::default(),
            preferred_mode: CaptureModeChoice::PrimaryMonitor,
            quality_preset: initial_quality,
            diagnostics_expanded: false,
            autostart_enabled: initial_autostart_enabled,
            autostart_busy: false,
            autostart_error: None,
            volume_level: 0.75,
            last_audible_volume: 0.75,
            volume_muted: false,
            volume_tick_counter: 0,
            volume_poll_in_flight: false,
            volume_apply_in_flight: None,
            pending_volume_action: None,
            volume_user_hold: None,
            pin_input: String::new(),
            pin_error_missing_digits: false,
            direct_ip_input: String::new(),
            direct_ip_busy: false,
            direct_ip_allow_non_lan: false,
            direct_ip_requires_non_lan_confirm: false,
            direct_ip_error: None,
            doctor_copy_status: None,
            quitting: false,
            tray_rx_slot: Arc::new(Mutex::new(Some(tray_cmd_rx))),
            engine_rx_slot: Arc::new(Mutex::new(Some(engine_ev_rx))),
            open_inspector_on_boot,
            start_in_background,
        };

        let boot_task = Task::perform(
            async move {
                let sni_present = is_status_notifier_watcher_available().await;
                let handle = if sni_present {
                    match spawn_tray_service(boot_tray_tx, locale, initial_autostart_enabled).await
                    {
                        Ok(h) => Some(TrayHandle(Arc::new(h))),
                        Err(err) => {
                            if start_in_background {
                                eprintln!(
                                    "[ThrowBeam] Tray service not ready yet ({err}); retrying in background."
                                );
                            } else {
                                eprintln!(
                                    "[ThrowBeam] Tray service unavailable ({err}); opening Control Sheet directly."
                                );
                            }
                            None
                        }
                    }
                } else {
                    None
                };
                let tray_available = handle.is_some();
                (tray_available, handle)
            },
            |(tray_available, tray_handle)| Message::BootCompleted {
                tray_available,
                tray_handle,
            },
        );

        let discover_task = app.start_discovery_scan(Instant::now());

        (app, Task::batch([boot_task, discover_task]))
    }

    fn spawn_tray_retry_task(&mut self) -> Task<Message> {
        if self.quitting || self.tray_available || self.tray_retry_active {
            return Task::none();
        }
        self.tray_retry_active = true;
        let tray_cmd_tx = self.tray_cmd_tx.clone();
        let locale = self.locale;
        let autostart_enabled = self.autostart_enabled;
        let quit_rx = self.quit_tx.subscribe();
        Task::perform(
            async move {
                let quit_check = quit_rx.clone();
                let handle = retry_attach_tray_with(
                    TRAY_RETRY_INTERVAL,
                    TRAY_RETRY_MAX_ATTEMPTS,
                    quit_rx,
                    is_status_notifier_watcher_available,
                    || {
                        let tx = tray_cmd_tx.clone();
                        async move {
                            spawn_tray_service(tx, locale, autostart_enabled)
                                .await
                                .map(|h| TrayHandle(Arc::new(h)))
                                .map_err(|e| e.to_string())
                        }
                    },
                )
                .await;
                if let Some(h) = handle {
                    if *quit_check.borrow() {
                        h.0.shutdown().await;
                        return None;
                    }
                    Some(h)
                } else {
                    None
                }
            },
            Message::TrayRetryCompleted,
        )
    }

    fn start_set_autostart(&mut self, enabled: bool) -> Task<Message> {
        if self.quitting || self.autostart_busy {
            return Task::none();
        }
        self.autostart_busy = true;
        self.autostart_error = None;
        let sync = self.sync_tray_task();
        let task = Task::perform(
            async move { set_autostart_enabled(enabled).await },
            Message::AutostartUpdated,
        );
        Task::batch([sync, task])
    }

    fn persist_settings_task(&mut self) -> Task<Message> {
        if self.quitting {
            return Task::none();
        }
        self.settings_save_seq = self.settings_save_seq.saturating_add(1);
        let seq = self.settings_save_seq;
        let applied_seq = Arc::clone(&self.settings_applied_seq);
        let save_lock = Arc::clone(&self.settings_save_lock);
        let settings = self.settings.clone();
        Task::perform(
            async move {
                let _guard = save_lock.lock().await;
                if seq < applied_seq.load(Ordering::Acquire) {
                    return;
                }
                applied_seq.store(seq, Ordering::Release);
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = settings.save_default() {
                        eprintln!("[ThrowBeam] Failed to persist user settings: {err}");
                    }
                })
                .await;
            },
            |()| Message::NoOp,
        )
    }

    fn spawn_reload_paired_receivers_task() -> Task<Message> {
        Task::perform(
            async move {
                tokio::task::spawn_blocking(load_default_paired_receivers)
                    .await
                    .unwrap_or_default()
            },
            |(entries, keys)| Message::PairedReceiversLoaded(entries, keys),
        )
    }

    fn start_forget_receiver(
        &mut self,
        device_id: String,
        endpoint_alias: String,
        device_name: String,
    ) -> Task<Message> {
        if self.quitting {
            return Task::none();
        }
        let target_norm = normalize_device_id(&device_id);
        let active_matches = self
            .snapshot
            .active_device_id
            .as_deref()
            .is_some_and(|aid| normalize_device_id(aid) == target_norm);
        if active_matches && self.is_casting_active() {
            self.engine.request_stop();
        }
        Task::perform(
            async move {
                let fallback_name = device_name.clone();
                match tokio::task::spawn_blocking(move || {
                    run_forget_receiver_at(
                        CredentialVault::default_path_checked(),
                        &device_id,
                        &endpoint_alias,
                        &device_name,
                    )
                })
                .await
                {
                    Ok(res) => res,
                    Err(join_err) => {
                        eprintln!("[ThrowBeam] Forget receiver worker failed: {join_err}");
                        (
                            ForgetReceiverOutcome::Failed {
                                device_name: fallback_name,
                            },
                            None,
                        )
                    }
                }
            },
            |(outcome, paired_state)| Message::ReceiverForgetCompleted {
                outcome,
                paired_state,
            },
        )
    }

    fn has_inspector_window(&self) -> bool {
        self.windows
            .values()
            .any(|kind| matches!(kind, WindowKind::Inspector))
    }

    fn should_poll_inspector(&self) -> bool {
        self.has_inspector_window() && !self.quitting
    }

    fn is_casting_active(&self) -> bool {
        matches!(
            self.snapshot.phase,
            SessionPhase::WaitingPortal
                | SessionPhase::Connecting
                | SessionPhase::WaitingPin { .. }
                | SessionPhase::Streaming
                | SessionPhase::Stopping
        )
    }

    fn find_window(&self, pred: impl Fn(&WindowKind) -> bool) -> Option<window::Id> {
        self.windows
            .iter()
            .find_map(|(id, kind)| pred(kind).then_some(*id))
    }

    fn spawn_discovery_task() -> Task<Message> {
        Task::perform(
            async move {
                let (mdns_res, avahi_res) = tokio::join!(
                    discover_receivers_async(DISCOVERY_TIMEOUT, None),
                    discover_avahi_receivers(DISCOVERY_TIMEOUT),
                );
                combine_discovery_backends(mdns_res, avahi_res)
            },
            Message::DiscoveryUpdated,
        )
    }

    fn start_discovery_scan(&mut self, now: Instant) -> Task<Message> {
        if self.quitting || self.discovery_in_flight {
            return Task::none();
        }
        self.discovery_in_flight = true;
        self.discovery_state = DiscoveryState::Scanning;
        self.last_discovery_started = Some(now);
        let sync = self.sync_tray_task();
        let scan = Self::spawn_discovery_task();
        Task::batch([sync, scan])
    }

    fn should_trigger_debounced_discovery(&self, now: Instant) -> bool {
        if self.quitting || self.discovery_in_flight {
            return false;
        }
        if let Some(last_done) = self.last_discovery_completed {
            if now.saturating_duration_since(last_done) < DISCOVERY_OPEN_COOLDOWN {
                return false;
            }
        }
        if let Some(last_start) = self.last_discovery_started {
            if now.saturating_duration_since(last_start) < DISCOVERY_OPEN_COOLDOWN {
                return false;
            }
        }
        true
    }

    fn maybe_refresh_discovery_on_open(&mut self, now: Instant) -> Task<Message> {
        if self.should_trigger_debounced_discovery(now) {
            self.start_discovery_scan(now)
        } else {
            Task::none()
        }
    }

    fn current_volume_target(&self) -> VolumeTarget {
        match (&self.snapshot.phase, self.snapshot.node_id) {
            (SessionPhase::Streaming, Some(nid)) => VolumeTarget::PipeWireNode(nid),
            _ => VolumeTarget::DefaultSink,
        }
    }

    fn spawn_poll_volume_task(&mut self) -> Task<Message> {
        if self.volume_poll_in_flight || self.quitting {
            return Task::none();
        }
        let target = self.current_volume_target();
        self.volume_poll_in_flight = true;
        Task::perform(
            async move {
                let res = tokio::task::spawn_blocking(move || {
                    poll_volume_with_runner(target, |prog, args| {
                        run_audio_cli_sync_bounded(prog, args, Duration::from_millis(350))
                    })
                })
                .await
                .ok()
                .flatten();
                (target, res)
            },
            |(target, res)| Message::VolumePolled(target, res),
        )
    }

    fn enqueue_volume_action(&mut self, action: PendingVolumeAction) -> Task<Message> {
        let target = self.current_volume_target();
        self.volume_user_hold = Some((target, Instant::now() + Duration::from_millis(800)));
        if self.volume_apply_in_flight.is_some() {
            self.pending_volume_action = Some((target, action));
            return Task::none();
        }
        self.volume_apply_in_flight = Some(target);
        Self::spawn_apply_volume_task(action, target)
    }

    fn spawn_apply_volume_task(action: PendingVolumeAction, target: VolumeTarget) -> Task<Message> {
        Task::perform(
            async move {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = apply_volume_with_runner(action, target, |prog, args| {
                        run_audio_cli_sync_bounded(prog, args, Duration::from_millis(350))
                    });
                })
                .await;
            },
            |()| Message::VolumeApplied,
        )
    }

    fn sync_tray_task(&mut self) -> Task<Message> {
        if self.quitting {
            return Task::none();
        }
        let Some(handle) = self.tray_handle.as_ref().map(|h| Arc::clone(&h.0)) else {
            return Task::none();
        };
        self.tray_sync_seq = self.tray_sync_seq.saturating_add(1);
        let seq = self.tray_sync_seq;
        let applied_seq = Arc::clone(&self.tray_applied_seq);
        let update_lock = Arc::clone(&self.tray_update_lock);

        let locale = self.locale;
        let devices = self.discovered_devices.clone();
        let discovery_state = self.discovery_state.clone();
        let is_casting = self.is_casting_active();
        let active_device_id = self.snapshot.active_device_id.clone();
        let active_mode = self.snapshot.active_mode;
        let autostart_enabled = self.autostart_enabled;
        let autostart_busy = self.autostart_busy;
        let paired_device_keys = self.paired_device_keys.clone();
        let active_target_name = if is_casting {
            Some(self.snapshot.target_name.clone())
        } else {
            None
        };
        let status_line = match &self.snapshot.phase {
            SessionPhase::Idle => match &self.snapshot.status_notice {
                Some(StatusNotice::StoppedOnScreenLock) => {
                    locale.status_stopped_screen_lock().to_string()
                }
                Some(StatusNotice::ReceiverForgotten { device_name }) => {
                    locale.status_receiver_forgotten(device_name)
                }
                _ => locale.tray_status_ready().to_string(),
            },
            SessionPhase::WaitingPortal => locale.tray_status_choose_display().to_string(),
            SessionPhase::Connecting => locale.tray_status_connecting(&self.snapshot.target_name),
            SessionPhase::WaitingPin { device_name } => {
                locale.tray_status_code_required(device_name)
            }
            SessionPhase::Streaming => format!(
                "ThrowBeam · {} ({})",
                self.snapshot.target_name,
                active_mode.active_badge_for(locale)
            ),
            SessionPhase::Stopping => locale.status_disconnecting().to_string(),
            SessionPhase::Error(e) => match &self.snapshot.status_notice {
                Some(StatusNotice::IdentityMismatch { device_name, .. }) => {
                    locale.identity_mismatch_warning(device_name)
                }
                _ => locale.tray_status_error(e),
            },
        };

        Task::perform(
            async move {
                let _guard = update_lock.lock().await;
                if seq < applied_seq.load(Ordering::Acquire) {
                    return;
                }
                applied_seq.store(seq, Ordering::Release);
                let _ = handle
                    .update(move |tray| {
                        tray.locale = locale;
                        tray.discovered_devices = devices;
                        tray.discovery_state = discovery_state;
                        tray.active_device_id = active_device_id;
                        tray.active_target_name = active_target_name;
                        tray.active_mode = active_mode;
                        tray.is_casting = is_casting;
                        tray.status_line = status_line;
                        tray.autostart_enabled = autostart_enabled;
                        tray.autostart_busy = autostart_busy;
                        tray.paired_device_keys = paired_device_keys;
                    })
                    .await;
            },
            |()| Message::NoOp,
        )
    }

    fn open_inspector_window(&mut self, xdg_token: Option<String>) -> Task<Message> {
        if self.quitting {
            return Task::none();
        }
        self.engine.refresh_snapshot(&mut self.snapshot);
        let refresh = self.maybe_refresh_discovery_on_open(Instant::now());
        if let Some(existing) = self.find_window(|k| matches!(k, WindowKind::Inspector)) {
            let attention = if xdg_token.is_some() {
                window::request_user_attention(existing, Some(window::UserAttention::Informational))
            } else {
                Task::none()
            };
            let poll_vol = self.spawn_poll_volume_task();
            return Task::batch([window::gain_focus(existing), attention, poll_vol, refresh]);
        }
        let (id, open_task) = window::open(throwbeam_window_settings(
            Size::new(476.0, 640.0),
            Size::new(408.0, 480.0),
        ));
        self.windows.insert(id, WindowKind::Inspector);
        let attention = if xdg_token.is_some() {
            window::request_user_attention(id, Some(window::UserAttention::Informational))
        } else {
            Task::none()
        };
        let poll_vol = self.spawn_poll_volume_task();
        Task::batch([
            open_task.map(|_| Message::NoOp),
            attention,
            poll_vol,
            refresh,
        ])
    }

    /// Resolves the currently active casting target using normalized device ID matching against
    /// `discovered_devices` with fallback to the retained `self.active_device` snapshot so
    /// temporary mDNS drops or MAC casing changes never break `AudioOnly <-> Video` handoffs.
    fn resolve_active_device(&self) -> Option<DiscoveredDevice> {
        if let Some(active_id) = self.snapshot.active_device_id.as_deref() {
            let active_norm = normalize_device_id(active_id);
            if let Some(dev) = self
                .discovered_devices
                .iter()
                .find(|d| normalize_device_id(&d.id) == active_norm)
            {
                return Some(dev.clone());
            }
            if let Some(dev) = self
                .active_device
                .as_ref()
                .filter(|d| normalize_device_id(&d.id) == active_norm)
            {
                return Some(dev.clone());
            }
        }
        self.active_device.clone()
    }

    /// Starts casting to `device` in `mode`, or hot-swaps capture mode seamlessly in-place if
    /// already streaming video to that exact `device`. Transitions between video and `AudioOnly`
    /// restart the RTSP session so `streamType = 110` setup matches the requested mode.
    fn cast_or_switch_mode(
        &mut self,
        device: DiscoveredDevice,
        mode: CaptureModeChoice,
    ) -> Task<Message> {
        let effective_mode = if device.is_audio_only() {
            CaptureModeChoice::AudioOnly
        } else {
            mode
        };
        self.preferred_mode = effective_mode;
        self.active_device = Some(device.clone());
        self.engine.refresh_snapshot(&mut self.snapshot);
        let device_norm = normalize_device_id(&device.id);
        let already_on_this_device = matches!(self.snapshot.phase, SessionPhase::Streaming)
            && self
                .snapshot
                .active_device_id
                .as_deref()
                .is_some_and(|aid| normalize_device_id(aid) == device_norm);

        if already_on_this_device
            && self.snapshot.active_mode.is_audio_only() == effective_mode.is_audio_only()
        {
            if !effective_mode.is_audio_only() {
                let use_restore_token = effective_mode != CaptureModeChoice::SingleWindow;
                self.engine
                    .set_capture_mode(effective_mode, use_restore_token);
            }
            return self.sync_tray_task();
        }

        let close_pin = self.close_windows_matching(|k| matches!(k, WindowKind::PinModal { .. }));
        let engine = Arc::clone(&self.engine);
        let req = StartCastRequest {
            device,
            capture_mode: effective_mode,
            quality_preset: self.quality_preset,
            require_verified_pairing: self.settings.require_verified_pairing,
            stop_mirror_on_screen_lock: self.settings.stop_mirror_on_screen_lock,
            inhibit_sleep_while_casting: self.settings.inhibit_sleep_while_casting,
            share_now_playing: self.settings.share_now_playing,
        };
        let start = Task::perform(
            async move {
                engine.start_session(req).await;
            },
            |()| Message::NoOp,
        );
        Task::batch([close_pin, start])
    }

    fn close_windows_matching(&mut self, pred: impl Fn(&WindowKind) -> bool) -> Task<Message> {
        let ids: Vec<window::Id> = self
            .windows
            .iter()
            .filter_map(|(id, kind)| pred(kind).then_some(*id))
            .collect();
        let mut tasks = Vec::with_capacity(ids.len());
        for id in ids {
            self.windows.remove(&id);
            tasks.push(window::close(id));
        }
        Task::batch(tasks)
    }

    fn begin_graceful_quit(&mut self) -> Task<Message> {
        if self.quitting {
            return Task::none();
        }
        self.quitting = true;
        self.tray_retry_active = false;
        let _ = self.quit_tx.send(true);
        let close_all = self.close_windows_matching(|_| true);
        let engine = Arc::clone(&self.engine);
        let tray_handle = self.tray_handle.take();
        let shutdown = Task::perform(
            async move {
                // Cooperative Dual TEARDOWN (bounded ~1.5 s timeout) + clean ksni shutdown
                engine.stop_gracefully(Duration::from_millis(1500)).await;
                if let Some(handle) = tray_handle {
                    handle.0.shutdown().await;
                }
            },
            |()| Message::QuitFinished,
        );
        Task::batch([close_all, shutdown])
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::BootCompleted {
                tray_available,
                tray_handle,
            } => {
                self.tray_available = tray_available;
                self.tray_handle = tray_handle;
                let sync = self.sync_tray_task();
                if self.start_in_background {
                    if !tray_available {
                        let retry = self.spawn_tray_retry_task();
                        return Task::batch([sync, retry]);
                    }
                    return sync;
                }
                if !tray_available || self.open_inspector_on_boot {
                    let open = self.open_inspector_window(None);
                    return Task::batch([sync, open]);
                }
                sync
            }
            Message::TrayRetryCompleted(maybe_handle) => {
                self.tray_retry_active = false;
                let Some(handle) = maybe_handle else {
                    return Task::none();
                };
                if self.quitting {
                    return Task::perform(
                        async move {
                            handle.0.shutdown().await;
                        },
                        |()| Message::NoOp,
                    );
                }
                if self.tray_handle.is_none() {
                    self.tray_available = true;
                    self.tray_handle = Some(handle);
                    return self.sync_tray_task();
                }
                Task::perform(
                    async move {
                        handle.0.shutdown().await;
                    },
                    |()| Message::NoOp,
                )
            }
            Message::Tray(cmd) => match cmd {
                TrayCommand::CastWithMode { device, mode } => {
                    self.cast_or_switch_mode(*device, mode)
                }
                TrayCommand::RefreshDiscovery => self.start_discovery_scan(Instant::now()),
                TrayCommand::StopCasting => {
                    self.engine.request_stop();
                    self.engine.refresh_snapshot(&mut self.snapshot);
                    let close_pin =
                        self.close_windows_matching(|k| matches!(k, WindowKind::PinModal { .. }));
                    Task::batch([self.sync_tray_task(), close_pin])
                }
                TrayCommand::OpenDirectIp { xdg_token } => {
                    if let Some(existing) =
                        self.find_window(|k| matches!(k, WindowKind::DirectIpModal))
                    {
                        let attention = if xdg_token.is_some() {
                            window::request_user_attention(
                                existing,
                                Some(window::UserAttention::Informational),
                            )
                        } else {
                            Task::none()
                        };
                        return Task::batch([window::gain_focus(existing), attention]);
                    }
                    self.direct_ip_error = None;
                    self.direct_ip_busy = false;
                    self.direct_ip_allow_non_lan = false;
                    self.direct_ip_requires_non_lan_confirm = false;
                    let (id, open_task) = window::open(throwbeam_window_settings(
                        Size::new(468.0, 336.0),
                        Size::new(400.0, 290.0),
                    ));
                    self.windows.insert(id, WindowKind::DirectIpModal);
                    let attention = if xdg_token.is_some() {
                        window::request_user_attention(
                            id,
                            Some(window::UserAttention::Informational),
                        )
                    } else {
                        Task::none()
                    };
                    Task::batch([open_task.map(|_| Message::NoOp), attention])
                }
                TrayCommand::OpenInspector { xdg_token } => self.open_inspector_window(xdg_token),
                TrayCommand::SetAutostart(enabled) => self.start_set_autostart(enabled),
                TrayCommand::SetLocale(locale) => {
                    if self.locale != locale {
                        self.locale = locale;
                        self.settings.language = Some(locale.code().to_string());
                        let sync = self.sync_tray_task();
                        let save = self.persist_settings_task();
                        return Task::batch([sync, save]);
                    }
                    Task::none()
                }
                TrayCommand::ForgetReceiver {
                    device_id,
                    endpoint_alias,
                    device_name,
                } => self.start_forget_receiver(device_id, endpoint_alias, device_name),
                TrayCommand::Quit => self.begin_graceful_quit(),
            },
            Message::SelectCaptureMode(mode) => {
                self.engine.refresh_snapshot(&mut self.snapshot);
                if matches!(
                    self.snapshot.phase,
                    SessionPhase::Streaming | SessionPhase::Connecting
                ) {
                    let active_dev = self.resolve_active_device();
                    if active_dev
                        .as_ref()
                        .is_some_and(DiscoveredDevice::is_audio_only)
                        && !mode.is_audio_only()
                    {
                        return Task::none();
                    }
                    if self.snapshot.audio_only != mode.is_audio_only() {
                        if let Some(dev) = active_dev {
                            return self.cast_or_switch_mode(dev, mode);
                        }
                        return Task::none();
                    }
                    self.preferred_mode = mode;
                    if !mode.is_audio_only() {
                        let use_restore_token = mode != CaptureModeChoice::SingleWindow;
                        self.engine.set_capture_mode(mode, use_restore_token);
                    }
                    return self.sync_tray_task();
                }
                self.preferred_mode = mode;
                Task::none()
            }
            Message::SelectQualityPreset(preset) => {
                self.quality_preset = preset;
                self.settings.default_quality = Some(preset);
                self.engine.refresh_snapshot(&mut self.snapshot);
                if matches!(self.snapshot.phase, SessionPhase::Streaming)
                    && !self.snapshot.audio_only
                {
                    self.engine.set_quality_preset(preset);
                }
                self.persist_settings_task()
            }
            Message::ToggleDiagnostics => {
                self.diagnostics_expanded = !self.diagnostics_expanded;
                Task::none()
            }
            Message::SetAutostart(enabled) => self.start_set_autostart(enabled),
            Message::AutostartUpdated(res) => {
                self.autostart_busy = false;
                match res {
                    Ok(state) => {
                        self.autostart_enabled = state.enabled;
                        self.autostart_error = None;
                    }
                    Err(err) => {
                        eprintln!("[ThrowBeam] Failed to update login autostart: {err}");
                        self.autostart_error = Some(err);
                    }
                }
                self.sync_tray_task()
            }
            Message::SetRequireVerifiedPairing(enabled) => {
                self.settings.require_verified_pairing = enabled;
                self.persist_settings_task()
            }
            Message::SetStopMirrorOnScreenLock(enabled) => {
                self.settings.stop_mirror_on_screen_lock = enabled;
                self.engine.set_stop_mirror_on_screen_lock(enabled);
                self.persist_settings_task()
            }
            Message::SetInhibitSleepWhileCasting(enabled) => {
                self.settings.inhibit_sleep_while_casting = enabled;
                self.engine.set_inhibit_sleep_while_casting(enabled);
                self.persist_settings_task()
            }
            Message::SetShareNowPlaying(enabled) => {
                self.settings.share_now_playing = enabled;
                self.engine.set_share_now_playing(enabled);
                self.persist_settings_task()
            }
            Message::ForgetReceiver {
                device_id,
                endpoint_alias,
                device_name,
            } => self.start_forget_receiver(device_id, endpoint_alias, device_name),
            Message::ReceiverForgetCompleted {
                outcome,
                paired_state,
            } => {
                if let Some((paired_receivers, paired_keys)) = paired_state {
                    self.paired_receivers = paired_receivers;
                    self.paired_device_keys = paired_keys;
                }
                match outcome {
                    ForgetReceiverOutcome::Removed { device_name } => {
                        self.engine.clear_error_phase_with_notice(Some(
                            StatusNotice::ReceiverForgotten { device_name },
                        ));
                        self.engine.refresh_snapshot(&mut self.snapshot);
                    }
                    ForgetReceiverOutcome::NotFound => {
                        if matches!(
                            self.snapshot.status_notice,
                            Some(StatusNotice::ReceiverForgotten { .. })
                        ) {
                            self.engine.set_status_notice(None);
                        }
                        self.engine.refresh_snapshot(&mut self.snapshot);
                    }
                    ForgetReceiverOutcome::Failed { device_name } => {
                        self.engine
                            .set_status_notice(Some(StatusNotice::ForgetReceiverFailed {
                                device_name,
                            }));
                        self.engine.refresh_snapshot(&mut self.snapshot);
                    }
                }
                self.sync_tray_task()
            }
            Message::PairedReceiversLoaded(paired_receivers, paired_keys) => {
                self.paired_receivers = paired_receivers;
                self.paired_device_keys = paired_keys;
                self.sync_tray_task()
            }
            Message::VolumeChanged(val) => {
                let clamped = val.clamp(0.0, 1.0);
                self.volume_level = clamped;
                self.volume_muted = false;
                if clamped > 0.02 {
                    self.last_audible_volume = clamped;
                }
                if matches!(self.snapshot.phase, SessionPhase::Streaming)
                    && self.snapshot.audio_only
                {
                    self.engine.set_volume_linear(clamped);
                    return Task::none();
                }
                self.enqueue_volume_action(PendingVolumeAction::SetScalar { level: clamped })
            }
            Message::ToggleVolumeMute => {
                let currently_silent = self.volume_muted || self.volume_level <= 0.005;
                if currently_silent {
                    let restore = if self.volume_level > 0.005 {
                        self.volume_level
                    } else {
                        self.last_audible_volume.clamp(0.10, 1.0)
                    };
                    self.volume_muted = false;
                    self.volume_level = restore;
                    self.last_audible_volume = restore;
                    if matches!(self.snapshot.phase, SessionPhase::Streaming)
                        && self.snapshot.audio_only
                    {
                        self.engine.set_volume_linear(restore);
                        return Task::none();
                    }
                    self.enqueue_volume_action(PendingVolumeAction::SetMute {
                        muted: false,
                        restore_level: Some(restore),
                    })
                } else {
                    if self.volume_level > 0.02 {
                        self.last_audible_volume = self.volume_level;
                    }
                    self.volume_muted = true;
                    if matches!(self.snapshot.phase, SessionPhase::Streaming)
                        && self.snapshot.audio_only
                    {
                        self.engine.set_volume_linear(0.0);
                        return Task::none();
                    }
                    self.enqueue_volume_action(PendingVolumeAction::SetMute {
                        muted: true,
                        restore_level: None,
                    })
                }
            }
            Message::MaxVolumeRequested => {
                self.volume_level = 1.0;
                self.last_audible_volume = 1.0;
                self.volume_muted = false;
                if matches!(self.snapshot.phase, SessionPhase::Streaming)
                    && self.snapshot.audio_only
                {
                    self.engine.set_volume_linear(1.0);
                    return Task::none();
                }
                self.enqueue_volume_action(PendingVolumeAction::SetScalar { level: 1.0 })
            }
            Message::VolumePolled(polled_target, res) => {
                self.volume_poll_in_flight = false;
                let cur_target = self.current_volume_target();
                if polled_target != cur_target {
                    // Discard stale poll from a previous sink and immediately poll the new sink!
                    return if self.has_inspector_window() {
                        self.spawn_poll_volume_task()
                    } else {
                        Task::none()
                    };
                }
                let hold_active = self.volume_user_hold.is_some_and(|(held_tgt, until)| {
                    held_tgt == cur_target && Instant::now() < until
                });
                let apply_active = self.volume_apply_in_flight == Some(cur_target);
                if !hold_active && !apply_active {
                    if let Some((lvl, muted)) = res {
                        self.volume_level = lvl;
                        self.volume_muted = muted;
                        if lvl > 0.02 {
                            self.last_audible_volume = lvl;
                        }
                    }
                }
                Task::none()
            }
            Message::VolumeApplied => {
                if let Some((queued_target, next_action)) = self.pending_volume_action.take() {
                    let cur_target = self.current_volume_target();
                    if queued_target == cur_target {
                        self.volume_user_hold =
                            Some((cur_target, Instant::now() + Duration::from_millis(800)));
                        self.volume_apply_in_flight = Some(cur_target);
                        return Self::spawn_apply_volume_task(next_action, cur_target);
                    }
                    // Active sink changed while apply was in flight: drop queued write for the old
                    // sink so we never blast local speakers on teardown, and poll the new sink!
                    self.volume_apply_in_flight = None;
                    return if self.has_inspector_window() {
                        self.spawn_poll_volume_task()
                    } else {
                        Task::none()
                    };
                }
                let finished_target = self.volume_apply_in_flight.take();
                if finished_target != Some(self.current_volume_target())
                    && self.has_inspector_window()
                {
                    return self.spawn_poll_volume_task();
                }
                Task::none()
            }
            Message::Engine(ev) => match ev {
                EngineEvent::StatusChanged => {
                    self.engine.refresh_snapshot(&mut self.snapshot);
                    let sync = self.sync_tray_task();
                    let vol = if self.has_inspector_window() {
                        self.spawn_poll_volume_task()
                    } else {
                        Task::none()
                    };
                    Task::batch([sync, vol])
                }
                EngineEvent::CredentialsChanged => Self::spawn_reload_paired_receivers_task(),
                EngineEvent::CaptureModeChanged(mode) | EngineEvent::CaptureModeReverted(mode) => {
                    self.engine.refresh_snapshot(&mut self.snapshot);
                    self.snapshot.active_mode = mode;
                    self.preferred_mode = mode;
                    self.sync_tray_task()
                }
                EngineEvent::PinRequired { device_name } => {
                    self.engine.refresh_snapshot(&mut self.snapshot);
                    self.pin_input.clear();
                    self.pin_error_missing_digits = false;
                    if let Some(existing) =
                        self.find_window(|k| matches!(k, WindowKind::PinModal { .. }))
                    {
                        if let Some(kind) = self.windows.get_mut(&existing) {
                            *kind = WindowKind::PinModal { device_name };
                        }
                        return Task::batch([self.sync_tray_task(), window::gain_focus(existing)]);
                    }
                    let (id, open_task) = window::open(throwbeam_window_settings(
                        Size::new(448.0, 276.0),
                        Size::new(380.0, 252.0),
                    ));
                    self.windows
                        .insert(id, WindowKind::PinModal { device_name });
                    Task::batch([self.sync_tray_task(), open_task.map(|_| Message::NoOp)])
                }
                EngineEvent::Stopped => {
                    self.engine.refresh_snapshot(&mut self.snapshot);
                    if matches!(
                        self.snapshot.phase,
                        SessionPhase::Idle | SessionPhase::Error(_)
                    ) {
                        self.active_device = None;
                    }
                    let close_pin =
                        self.close_windows_matching(|k| matches!(k, WindowKind::PinModal { .. }));
                    let vol = if self.has_inspector_window() {
                        self.spawn_poll_volume_task()
                    } else {
                        Task::none()
                    };
                    Task::batch([self.sync_tray_task(), close_pin, vol])
                }
            },
            Message::DiscoveryUpdated(res) => {
                self.discovery_in_flight = false;
                self.last_discovery_completed = Some(Instant::now());
                self.engine.refresh_snapshot(&mut self.snapshot);
                match res {
                    Ok(devices) => {
                        self.discovered_devices = merge_discovered_devices_with_misses(
                            &self.discovered_devices,
                            &mut self.missed_discovery_sweeps,
                            devices,
                            self.snapshot.active_device_id.as_deref(),
                        );
                        self.discovery_state = DiscoveryState::Ready;
                    }
                    Err(err) => {
                        self.discovery_state = DiscoveryState::Error(err);
                    }
                }
                self.sync_tray_task()
            }
            Message::InspectorTick => {
                if self.should_poll_inspector() {
                    self.engine.refresh_snapshot(&mut self.snapshot);
                    self.volume_tick_counter = self.volume_tick_counter.wrapping_add(1);
                    if self.volume_tick_counter >= VOLUME_POLL_EVERY_TICKS {
                        self.volume_tick_counter = 0;
                        let cur_target = self.current_volume_target();
                        let hold_active = self.volume_user_hold.is_some_and(|(held_tgt, until)| {
                            held_tgt == cur_target && Instant::now() < until
                        });
                        let apply_active = self.volume_apply_in_flight == Some(cur_target);
                        if !hold_active && !apply_active {
                            return self.spawn_poll_volume_task();
                        }
                    }
                }
                Task::none()
            }
            Message::WindowClosed(id) => {
                let _ = self.windows.remove(&id);
                if !self.tray_available && !self.tray_retry_active && self.windows.is_empty() {
                    // Fallback window mode (no tray): closing the last window quits cleanly.
                    return self.begin_graceful_quit();
                }
                Task::none()
            }
            Message::PinInputChanged(val) => {
                self.pin_input = val.chars().filter(char::is_ascii_digit).take(4).collect();
                self.pin_error_missing_digits = false;
                Task::none()
            }
            Message::PinSubmitted => {
                let pin = self.pin_input.trim().to_string();
                if pin.len() != 4 {
                    self.pin_error_missing_digits = true;
                    return Task::none();
                }
                self.engine.submit_pin(pin);
                self.close_windows_matching(|k| matches!(k, WindowKind::PinModal { .. }))
            }
            Message::PinCancelled => {
                self.engine.request_stop();
                self.close_windows_matching(|k| matches!(k, WindowKind::PinModal { .. }))
            }
            Message::DirectIpInputChanged(val) => {
                self.direct_ip_input = val;
                self.direct_ip_error = None;
                self.direct_ip_allow_non_lan = false;
                self.direct_ip_requires_non_lan_confirm = false;
                Task::none()
            }
            Message::DirectIpAllowNonLanToggled(enabled) => {
                self.direct_ip_allow_non_lan = enabled;
                self.direct_ip_error = None;
                Task::none()
            }
            Message::DirectIpSubmitted => {
                let addr = self.direct_ip_input.trim().to_string();
                if addr.is_empty() || self.direct_ip_busy {
                    return Task::none();
                }
                match evaluate_direct_ip_input(&addr) {
                    DirectIpInputPolicy::BlockedCloudMetadata => {
                        self.direct_ip_error =
                            Some(self.locale.direct_ip_error_cloud_metadata().to_string());
                        return Task::none();
                    }
                    DirectIpInputPolicy::BlockedInvalidScope => {
                        self.direct_ip_error =
                            Some(self.locale.direct_ip_error_invalid_scope().to_string());
                        return Task::none();
                    }
                    DirectIpInputPolicy::RequiresNonLanConfirmation
                        if !self.direct_ip_allow_non_lan =>
                    {
                        self.direct_ip_error = Some(
                            self.locale
                                .direct_ip_error_non_lan_confirm_required()
                                .to_string(),
                        );
                        return Task::none();
                    }
                    DirectIpInputPolicy::Allowed
                    | DirectIpInputPolicy::RequiresNonLanConfirmation => {}
                }
                self.direct_ip_busy = true;
                self.direct_ip_error = None;
                let allow_non_lan = self.direct_ip_allow_non_lan;
                Task::perform(
                    async move {
                        probe_direct_ip_async_with_policy(
                            &addr,
                            Duration::from_secs(3),
                            allow_non_lan,
                        )
                        .await
                        .map_err(|e| classify_direct_ip_probe_error(&e))
                    },
                    Message::DirectIpProbeResult,
                )
            }
            Message::DirectIpProbeResult(res) => {
                self.direct_ip_busy = false;
                match res {
                    Ok(dev) => {
                        if dev.is_macos_receiver() {
                            self.direct_ip_error = Some(
                                self.locale
                                    .direct_ip_error_macos(&friendly_device_name(&dev)),
                            );
                            return Task::none();
                        }
                        if !dev.is_supported_receiver() {
                            self.direct_ip_error = Some(
                                self.locale
                                    .direct_ip_error_unsupported(&friendly_device_name(&dev)),
                            );
                            return Task::none();
                        }
                        self.direct_ip_error = None;
                        self.direct_ip_allow_non_lan = false;
                        self.direct_ip_requires_non_lan_confirm = false;
                        self.missed_discovery_sweeps
                            .remove(&normalize_device_id(&dev.id));
                        upsert_device(&mut self.discovered_devices, dev.clone());
                        if matches!(self.discovery_state, DiscoveryState::Error(_)) {
                            self.discovery_state = DiscoveryState::Ready;
                        }
                        let close =
                            self.close_windows_matching(|k| matches!(k, WindowKind::DirectIpModal));
                        let mode = if dev.is_audio_only() {
                            CaptureModeChoice::AudioOnly
                        } else {
                            self.preferred_mode
                        };
                        let cast = self.cast_or_switch_mode(dev, mode);
                        let sync = self.sync_tray_task();
                        Task::batch([close, cast, sync])
                    }
                    Err(probe_err) => {
                        match probe_err {
                            DirectIpProbeError::CloudMetadata => {
                                self.direct_ip_requires_non_lan_confirm = false;
                                self.direct_ip_allow_non_lan = false;
                                self.direct_ip_error =
                                    Some(self.locale.direct_ip_error_cloud_metadata().to_string());
                            }
                            DirectIpProbeError::InvalidScope => {
                                self.direct_ip_requires_non_lan_confirm = false;
                                self.direct_ip_allow_non_lan = false;
                                self.direct_ip_error =
                                    Some(self.locale.direct_ip_error_invalid_scope().to_string());
                            }
                            DirectIpProbeError::NonLanConfirmationRequired => {
                                self.direct_ip_requires_non_lan_confirm = true;
                                self.direct_ip_error = Some(
                                    self.locale
                                        .direct_ip_error_non_lan_confirm_required()
                                        .to_string(),
                                );
                            }
                            DirectIpProbeError::Other(msg) => {
                                self.direct_ip_error =
                                    Some(self.locale.direct_ip_probe_failed(&msg));
                            }
                        }
                        Task::none()
                    }
                }
            }
            Message::DirectIpCancelled => {
                self.close_windows_matching(|k| matches!(k, WindowKind::DirectIpModal))
            }
            Message::CopyDoctorBundleRequested => {
                self.doctor_copy_status = Some(DoctorCopyState::Collecting);
                Task::perform(
                    async move {
                        let report = collect_doctor_report().await;
                        report.render_bundle_text()
                    },
                    Message::DoctorBundleReady,
                )
            }
            Message::DoctorBundleReady(bundle) => {
                self.doctor_copy_status = Some(DoctorCopyState::Copied);
                iced::clipboard::write(bundle)
            }
            Message::QuitFinished => iced::exit(),
            Message::NoOp => Task::none(),
        }
    }

    fn title(&self, id: window::Id) -> String {
        match self.windows.get(&id) {
            Some(WindowKind::Inspector) => "ThrowBeam".to_string(),
            Some(WindowKind::PinModal { device_name }) => self.locale.window_title_pin(device_name),
            Some(WindowKind::DirectIpModal) => self.locale.window_title_direct_ip().to_string(),
            None => "ThrowBeam".to_string(),
        }
    }

    fn theme(&self, _id: window::Id) -> Theme {
        throwbeam_theme()
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            window::close_events().map(Message::WindowClosed),
            Subscription::run_with(
                TrayChannelKey(Arc::clone(&self.tray_rx_slot)),
                tray_command_stream,
            ),
            Subscription::run_with(
                EngineChannelKey(Arc::clone(&self.engine_rx_slot)),
                engine_event_stream,
            ),
        ];

        // Strictly gated 4 Hz zero-overhead polling: ZERO timer ticks fire when ThrowBeam window is closed!
        if self.should_poll_inspector() {
            subs.push(
                iced::time::every(Duration::from_millis(250)).map(|_| Message::InspectorTick),
            );
        }

        Subscription::batch(subs)
    }

    fn view(&self, id: window::Id) -> Element<'_, Message> {
        let locale = self.locale;
        match self.windows.get(&id) {
            Some(WindowKind::Inspector) => {
                let doctor_copy_status = self.doctor_copy_status.map(|state| match state {
                    DoctorCopyState::Collecting => locale.doctor_copy_collecting(),
                    DoctorCopyState::Copied => locale.doctor_copy_copied(),
                });
                view_inspector_with_discovery(
                    InspectorViewProps {
                        locale,
                        snapshot: &self.snapshot,
                        tray_available: self.tray_available,
                        discovered_devices: &self.discovered_devices,
                        paired_receivers: &self.paired_receivers,
                        preferred_mode: self.preferred_mode,
                        quality_preset: self.quality_preset,
                        volume_level: self.volume_level,
                        volume_muted: self.volume_muted,
                        diagnostics_expanded: self.diagnostics_expanded,
                        doctor_copy_status,
                        autostart_enabled: self.autostart_enabled,
                        autostart_busy: self.autostart_busy,
                        autostart_error: self.autostart_error.as_deref(),
                        require_verified_pairing: self.settings.require_verified_pairing,
                        stop_mirror_on_screen_lock: self.settings.stop_mirror_on_screen_lock,
                        inhibit_sleep_while_casting: self.settings.inhibit_sleep_while_casting,
                        share_now_playing: self.settings.share_now_playing,
                        on_select_mode: Message::SelectCaptureMode,
                        on_select_quality: Message::SelectQualityPreset,
                        on_cast_mode: |device, mode| {
                            Message::Tray(TrayCommand::CastWithMode {
                                device: Box::new(device),
                                mode,
                            })
                        },
                        on_volume_changed: Message::VolumeChanged,
                        on_toggle_mute: Message::ToggleVolumeMute,
                        on_max_volume: Message::MaxVolumeRequested,
                        on_toggle_diagnostics: Message::ToggleDiagnostics,
                        on_toggle_autostart: Message::SetAutostart,
                        on_toggle_require_verified_pairing: Message::SetRequireVerifiedPairing,
                        on_toggle_stop_mirror_on_lock: Message::SetStopMirrorOnScreenLock,
                        on_toggle_inhibit_sleep: Message::SetInhibitSleepWhileCasting,
                        on_toggle_share_now_playing: Message::SetShareNowPlaying,
                        on_forget_receiver: |device_id, endpoint_alias, device_name| {
                            Message::ForgetReceiver {
                                device_id,
                                endpoint_alias,
                                device_name,
                            }
                        },
                        on_stop: Message::Tray(TrayCommand::StopCasting),
                        on_refresh_discovery: Message::Tray(TrayCommand::RefreshDiscovery),
                        on_open_direct_ip: Message::Tray(TrayCommand::OpenDirectIp {
                            xdg_token: None,
                        }),
                        on_copy_doctor: Message::CopyDoctorBundleRequested,
                        on_quit: Message::Tray(TrayCommand::Quit),
                    },
                    &self.discovery_state,
                )
            }
            Some(WindowKind::PinModal { device_name }) => view_pin_modal(
                locale,
                device_name,
                &self.pin_input,
                self.pin_error_missing_digits
                    .then(|| locale.pin_error_four_digits()),
                Message::PinInputChanged,
                Message::PinSubmitted,
                Message::PinCancelled,
            ),
            Some(WindowKind::DirectIpModal) => view_direct_ip_modal(
                locale,
                &self.direct_ip_input,
                self.direct_ip_busy,
                self.direct_ip_allow_non_lan,
                self.direct_ip_requires_non_lan_confirm,
                self.direct_ip_error.as_deref(),
                Message::DirectIpInputChanged,
                Message::DirectIpAllowNonLanToggled,
                Message::DirectIpSubmitted,
                Message::DirectIpCancelled,
            ),
            None => iced::widget::text("ThrowBeam").into(),
        }
    }
}

struct TrayChannelKey(Arc<Mutex<Option<mpsc::UnboundedReceiver<TrayCommand>>>>);

impl std::hash::Hash for TrayChannelKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::ptr::hash(Arc::as_ptr(&self.0), state);
    }
}

fn tray_command_stream(key: &TrayChannelKey) -> iced::futures::stream::BoxStream<'static, Message> {
    let rx_opt = key.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    iced::futures::stream::unfold(rx_opt, |mut state| async move {
        let rx = state.as_mut()?;
        let cmd = rx.recv().await?;
        Some((Message::Tray(cmd), state))
    })
    .boxed()
}

struct EngineChannelKey(Arc<Mutex<Option<mpsc::UnboundedReceiver<EngineEvent>>>>);

impl std::hash::Hash for EngineChannelKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::ptr::hash(Arc::as_ptr(&self.0), state);
    }
}

fn engine_event_stream(
    key: &EngineChannelKey,
) -> iced::futures::stream::BoxStream<'static, Message> {
    let rx_opt = key.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    iced::futures::stream::unfold(rx_opt, |mut state| async move {
        let rx = state.as_mut()?;
        let ev = rx.recv().await?;
        Some((Message::Engine(ev), state))
    })
    .boxed()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliArgs {
    open_inspector: bool,
    start_in_background: bool,
    locale_override: Option<Locale>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliAction {
    Help,
    Version,
    Run(CliArgs),
}

const fn single_instance_should_open_controls(cli: &CliArgs) -> bool {
    !cli.start_in_background
}

fn parse_cli_args(args: &[String]) -> Result<CliAction, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(CliAction::Help);
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        return Ok(CliAction::Version);
    }

    let mut open_inspector = false;
    let mut start_in_background = false;
    let mut locale_override = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--inspector" || arg == "--controls" {
            open_inspector = true;
        } else if arg == "--background" || arg == "--tray" {
            start_in_background = true;
        } else if arg == "--lang" {
            let Some(raw) = iter.next() else {
                return Err(
                    "Missing value for --lang. Supported codes: en, es, fr, de, pt, it, zh, ja"
                        .to_string(),
                );
            };
            let Some(loc) = Locale::from_tag(raw) else {
                return Err(format!(
                    "Unsupported language '{raw}'. Supported codes: en, es, fr, de, pt, it, zh, ja"
                ));
            };
            locale_override = Some(loc);
        } else if let Some(raw) = arg.strip_prefix("--lang=") {
            let Some(loc) = Locale::from_tag(raw) else {
                return Err(format!(
                    "Unsupported language '{raw}'. Supported codes: en, es, fr, de, pt, it, zh, ja"
                ));
            };
            locale_override = Some(loc);
        }
    }

    if open_inspector && start_in_background {
        return Err("Cannot combine --background/--tray with --inspector/--controls.".to_string());
    }

    Ok(CliAction::Run(CliArgs {
        open_inspector,
        start_in_background,
        locale_override,
    }))
}

fn classify_direct_ip_probe_error(err: &CoreError) -> DirectIpProbeError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("cloud metadata") {
        DirectIpProbeError::CloudMetadata
    } else if lower.contains("unspecified, multicast, or broadcast") {
        DirectIpProbeError::InvalidScope
    } else if lower.contains("allow_non_lan") || lower.contains("non-lan/public") {
        DirectIpProbeError::NonLanConfirmationRequired
    } else {
        DirectIpProbeError::Other(msg)
    }
}

fn main() -> anyhow::Result<()> {
    let _ = harden_process_runtime();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_cli_args(&args) {
        Ok(CliAction::Help) => {
            println!(
                "ThrowBeam (v{}) — Native Top-Bar Menu & Desktop Control Sheet\n\n\
                 USAGE:\n    throwbeam-gui [--inspector | --controls | --background | --tray] [--lang <CODE>]\n\n\
                 OPTIONS:\n    --inspector, --controls    Open the ThrowBeam Control Sheet immediately on launch\n    --background, --tray       Start quietly in the top-bar tray (retries during early login; never auto-opens Control Sheet)\n    --lang <CODE>              Override UI language (en, es, fr, de, pt, it, zh, ja)\n    -h, --help                 Print help information\n    -V, --version              Print version information\n",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }
        Ok(CliAction::Version) => {
            println!("ThrowBeam v{}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Ok(CliAction::Run(cli)) => cli,
        Err(err) => {
            return Err(anyhow::anyhow!(err));
        }
    };

    let user_settings = UserSettings::load_default_or_default();
    let initial_locale = resolve_startup_locale(
        cli.locale_override,
        user_settings.language.as_deref(),
        Locale::detect_from_env(),
    );
    let open_existing_controls = single_instance_should_open_controls(&cli);

    let (ipc_listener, single_instance_guard) =
        match acquire_single_instance(open_existing_controls, cli.locale_override) {
            SingleInstanceOutcome::ActivatedExisting => {
                if !cli.start_in_background {
                    println!("[ThrowBeam] Activated existing ThrowBeam instance.");
                }
                return Ok(());
            }
            SingleInstanceOutcome::Primary(primary) => {
                (Some(primary.listener), Some(primary.guard))
            }
            SingleInstanceOutcome::Disabled => (None, None),
        };

    let initial_autostart_enabled = read_autostart_state().enabled;
    let (initial_paired_receivers, initial_paired_keys) = load_default_paired_receivers();
    let open_inspector = cli.open_inspector;
    let start_in_background = cli.start_in_background;
    let ipc_listener_slot = Arc::new(Mutex::new(ipc_listener));
    let boot_listener_slot = Arc::clone(&ipc_listener_slot);
    let boot_settings_slot = Arc::new(Mutex::new(Some(user_settings)));
    let boot_paired_slot = Arc::new(Mutex::new(Some((
        initial_paired_receivers,
        initial_paired_keys,
    ))));

    let run_result = iced::daemon(
        move || {
            let listener = boot_listener_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            let settings = boot_settings_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .unwrap_or_default();
            let (paired_receivers, paired_keys) = boot_paired_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .unwrap_or_default();
            ThrowBeamApp::boot_with_flags(
                open_inspector,
                start_in_background,
                initial_locale,
                initial_autostart_enabled,
                settings,
                paired_receivers,
                paired_keys,
                listener,
            )
        },
        ThrowBeamApp::update,
        ThrowBeamApp::view,
    )
    .title(ThrowBeamApp::title)
    .subscription(ThrowBeamApp::subscription)
    .theme(ThrowBeamApp::theme)
    .run()
    .map_err(|e| anyhow::anyhow!("ThrowBeam GUI exited with error: {e}"));

    drop(single_instance_guard);
    run_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use throwbeam_core::{AirPlayFeatures, AirPlayStatusFlags};

    fn sample_device(
        id: &str,
        name: &str,
        ip_last: u8,
        source: DiscoverySource,
    ) -> DiscoveredDevice {
        DiscoveredDevice {
            id: id.to_string(),
            name: name.to_string(),
            host_name: format!("{name}.local"),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, ip_last)),
            port: 7000,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SCREEN_MIRRORING | AirPlayFeatures::AUDIO),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: None,
            pairing_id: None,
            source_version: None,
            max_display_mode: None,
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: 0,
            discovery_source: source,
        }
    }

    fn sample_test_app() -> ThrowBeamApp {
        let (tray_tx, tray_rx) = mpsc::unbounded_channel();
        let (eng_tx, eng_rx) = mpsc::unbounded_channel();
        let (quit_tx, _quit_rx) = tokio::sync::watch::channel(false);
        ThrowBeamApp {
            locale: Locale::En,
            windows: BTreeMap::new(),
            tray_available: true,
            tray_handle: None,
            tray_retry_active: false,
            tray_cmd_tx: tray_tx,
            quit_tx,
            tray_sync_seq: 0,
            tray_applied_seq: Arc::new(AtomicU64::new(0)),
            tray_update_lock: Arc::new(tokio::sync::Mutex::new(())),
            settings: UserSettings::default(),
            settings_save_seq: 0,
            settings_applied_seq: Arc::new(AtomicU64::new(0)),
            settings_save_lock: Arc::new(tokio::sync::Mutex::new(())),
            engine: Arc::new(CastEngineController::new(eng_tx)),
            active_device: None,
            discovered_devices: Vec::new(),
            paired_receivers: Vec::new(),
            paired_device_keys: HashSet::new(),
            discovery_state: DiscoveryState::Ready,
            discovery_in_flight: false,
            last_discovery_started: None,
            last_discovery_completed: None,
            missed_discovery_sweeps: BTreeMap::new(),
            snapshot: InspectorSnapshot::default(),
            preferred_mode: CaptureModeChoice::PrimaryMonitor,
            quality_preset: StreamQualityPreset::Auto,
            diagnostics_expanded: false,
            autostart_enabled: false,
            autostart_busy: false,
            autostart_error: None,
            volume_level: 0.75,
            last_audible_volume: 0.75,
            volume_muted: false,
            volume_tick_counter: 0,
            volume_poll_in_flight: false,
            volume_apply_in_flight: None,
            pending_volume_action: None,
            volume_user_hold: None,
            pin_input: String::new(),
            pin_error_missing_digits: false,
            direct_ip_input: String::new(),
            direct_ip_busy: false,
            direct_ip_allow_non_lan: false,
            direct_ip_requires_non_lan_confirm: false,
            direct_ip_error: None,
            doctor_copy_status: None,
            quitting: false,
            tray_rx_slot: Arc::new(Mutex::new(Some(tray_rx))),
            engine_rx_slot: Arc::new(Mutex::new(Some(eng_rx))),
            open_inspector_on_boot: false,
            start_in_background: false,
        }
    }

    #[test]
    fn test_merge_discovered_devices_preserves_direct_ip_and_deduplicates() {
        let direct_tv = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            55,
            DiscoverySource::DirectIpGetInfo,
        );
        let mut list = Vec::new();
        upsert_device(&mut list, direct_tv);
        assert_eq!(list.len(), 1);

        // Empty mDNS sweep on a multicast-filtered VLAN keeps the Direct-IP receiver visible
        let after_empty_mdns = merge_discovered_devices(&list, Vec::new(), None);
        assert_eq!(after_empty_mdns.len(), 1);
        assert_eq!(after_empty_mdns[0].id, "AA:BB:CC:DD:EE:01");

        // When mDNS discovers the same display receiver, it deduplicates cleanly
        let mdns_tv = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            55,
            DiscoverySource::MdnsMulticast,
        );
        let merged = merge_discovered_devices(&after_empty_mdns, vec![mdns_tv], None);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].discovery_source, DiscoverySource::MdnsMulticast);
    }

    #[test]
    fn test_zero_idle_overhead_polling_gate() {
        let mut app = sample_test_app();

        // Closed Studio window -> 0 Hz (no timer polling), and trailing InspectorTick is a no-op
        assert!(!app.should_poll_inspector());
        assert_eq!(app.snapshot.meta_generation, 0);
        let _ = app.update(Message::InspectorTick);
        assert_eq!(
            app.snapshot.meta_generation, 0,
            "InspectorTick must skip snapshot refresh when Studio window is closed"
        );

        // Modal-only window -> still 0 Hz
        let modal_id = window::Id::unique();
        app.windows.insert(modal_id, WindowKind::DirectIpModal);
        assert!(!app.should_poll_inspector());

        // Studio open -> 4 Hz polling enabled and InspectorTick refreshes snapshot in place
        let studio_id = window::Id::unique();
        app.windows.insert(studio_id, WindowKind::Inspector);
        assert!(app.should_poll_inspector());
        let _ = app.update(Message::InspectorTick);
        assert_eq!(app.snapshot.meta_generation, 1);

        // Quitting -> 0 Hz immediately
        app.quitting = true;
        assert!(!app.should_poll_inspector());
    }

    #[test]
    fn test_discovery_excludes_and_evicts_macos_laptops_while_keeping_tvs() {
        let living_room = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            55,
            DiscoverySource::MdnsMulticast,
        );
        let mut laptop = sample_device(
            "AA:BB:CC:DD:EE:09",
            "Studio-Laptop",
            62,
            DiscoverySource::MdnsMulticast,
        );
        laptop.model = "Mac14,2".to_string();

        let mut stale_direct_mac = sample_device(
            "10:22:33:44:55:66",
            "Studio MacBook Pro",
            70,
            DiscoverySource::DirectIpGetInfo,
        );
        stale_direct_mac.model = "MacBookPro18,3".to_string();

        let merged = merge_discovered_devices(
            &[stale_direct_mac.clone()],
            vec![laptop, living_room.clone()],
            Some(stale_direct_mac.id.as_str()),
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, living_room.id);
        assert_eq!(merged[0].name, "Living Room");
    }

    #[test]
    fn test_direct_ip_probe_rejects_macos_receiver_with_clear_error() {
        let mut app = sample_test_app();
        app.direct_ip_input = "192.0.2.62".to_string();
        app.direct_ip_busy = true;

        let modal_id = window::Id::unique();
        app.windows.insert(modal_id, WindowKind::DirectIpModal);

        let mut laptop = sample_device(
            "AA:BB:CC:DD:EE:09",
            "Studio-Laptop",
            62,
            DiscoverySource::DirectIpGetInfo,
        );
        laptop.model = "Mac14,2".to_string();

        let _ = app.update(Message::DirectIpProbeResult(Ok(laptop)));
        assert!(!app.direct_ip_busy);
        assert_eq!(
            app.direct_ip_error.as_deref(),
            Some("Studio-Laptop is a macOS computer (unsupported as a ThrowBeam display target).")
        );
        assert!(app.discovered_devices.is_empty());
        assert!(app.windows.contains_key(&modal_id));
        assert!(!app.is_casting_active());
    }

    #[test]
    fn test_parse_wpctl_volume_handles_normal_muted_clamped_and_malformed() {
        assert_eq!(parse_wpctl_volume("Volume: 0.65\n"), Some((0.65, false)));
        assert_eq!(
            parse_wpctl_volume("Volume: 0.42 [MUTED]\n"),
            Some((0.42, true))
        );
        assert_eq!(
            parse_wpctl_volume("Volume: 0.00 [MUTED]"),
            Some((0.0, true))
        );
        assert_eq!(parse_wpctl_volume("Volume: 1.35\n"), Some((1.0, false)));
        assert_eq!(parse_wpctl_volume("Volume: -0.20\n"), Some((0.0, false)));
        assert_eq!(parse_wpctl_volume(""), None);
        assert_eq!(parse_wpctl_volume("Volume: nan\n"), None);
        assert_eq!(parse_wpctl_volume("Could not connect to PipeWire"), None);
    }

    #[test]
    fn test_preferred_mode_diagnostics_and_throwbeam_window_titles() {
        let mut app = sample_test_app();
        let inspector_id = window::Id::unique();
        let pin_id = window::Id::unique();
        let ip_id = window::Id::unique();
        app.windows.insert(inspector_id, WindowKind::Inspector);
        app.windows.insert(
            pin_id,
            WindowKind::PinModal {
                device_name: "Living Room".to_string(),
            },
        );
        app.windows.insert(ip_id, WindowKind::DirectIpModal);

        assert_eq!(app.title(inspector_id), "ThrowBeam");
        assert_eq!(app.title(pin_id), "ThrowBeam — Pair Living Room");
        assert_eq!(app.title(ip_id), "ThrowBeam — Connect to Display");

        assert_eq!(app.preferred_mode, CaptureModeChoice::PrimaryMonitor);
        let _ = app.update(Message::SelectCaptureMode(
            CaptureModeChoice::Virtual1080p60,
        ));
        assert_eq!(app.preferred_mode, CaptureModeChoice::Virtual1080p60);

        // Engine fallback (e.g. closing Single Window -> Mirror Display) syncs preferred_mode too
        let _ = app.update(Message::Engine(EngineEvent::CaptureModeChanged(
            CaptureModeChoice::PrimaryMonitor,
        )));
        assert_eq!(app.preferred_mode, CaptureModeChoice::PrimaryMonitor);

        assert!(!app.diagnostics_expanded);
        let _ = app.update(Message::ToggleDiagnostics);
        assert!(app.diagnostics_expanded);
        let _ = app.update(Message::ToggleDiagnostics);
        assert!(!app.diagnostics_expanded);

        assert!(
            throwbeam_window_icon().is_some(),
            "64x64 ThrowBeam window icon must build cleanly"
        );
        let ws = throwbeam_window_settings(Size::new(476.0, 640.0), Size::new(408.0, 480.0));
        assert_eq!(
            ws.platform_specific.application_id,
            "com.throwbeam.ThrowBeam"
        );
        assert!(!ws
            .platform_specific
            .application_id
            .to_ascii_lowercase()
            .contains("airplay"));
    }

    #[test]
    fn test_volume_slider_zero_and_single_click_unmute_state_machine() {
        let mut app = sample_test_app();
        // Simulate an in-flight wpctl task so coalesced pending_volume_action can be inspected
        // deterministically without spawning external subprocesses.
        app.volume_apply_in_flight = Some(VolumeTarget::DefaultSink);

        // 1. Dragging slider to 0.42 updates scalar and remembers last_audible_volume = 0.42
        let _ = app.update(Message::VolumeChanged(0.42));
        assert!((app.volume_level - 0.42).abs() < 1e-5);
        assert!(!app.volume_muted);
        assert!((app.last_audible_volume - 0.42).abs() < 1e-5);
        let idle_tgt = app.current_volume_target();
        assert_eq!(idle_tgt, VolumeTarget::DefaultSink);
        assert_eq!(
            app.pending_volume_action
                .map(|(t, a)| (t, a.wpctl_commands(t))),
            Some((
                VolumeTarget::DefaultSink,
                vec![
                    vec![
                        "set-mute".to_string(),
                        "@DEFAULT_AUDIO_SINK@".to_string(),
                        "0".to_string()
                    ],
                    vec![
                        "set-volume".to_string(),
                        "@DEFAULT_AUDIO_SINK@".to_string(),
                        "0.420".to_string()
                    ],
                ]
            ))
        );

        // 2. Dragging slider to 0.0 writes genuine 0.000 scalar (NOT leaving 0.42 behind [MUTED])
        let _ = app.update(Message::VolumeChanged(0.0));
        assert_eq!(app.volume_level, 0.0);
        assert!(!app.volume_muted);
        assert!((app.last_audible_volume - 0.42).abs() < 1e-5);
        assert_eq!(
            app.pending_volume_action
                .map(|(t, a)| (t, a.wpctl_commands(t))),
            Some((
                VolumeTarget::DefaultSink,
                vec![
                    vec![
                        "set-mute".to_string(),
                        "@DEFAULT_AUDIO_SINK@".to_string(),
                        "0".to_string()
                    ],
                    vec![
                        "set-volume".to_string(),
                        "@DEFAULT_AUDIO_SINK@".to_string(),
                        "0.000".to_string()
                    ],
                ]
            ))
        );

        // 3. Clicking the speaker icon when volume == 0.0 (unmuted) unmutes on the FIRST click!
        let _ = app.update(Message::ToggleVolumeMute);
        assert!(!app.volume_muted);
        assert!((app.volume_level - 0.42).abs() < 1e-5);
        assert_eq!(
            app.pending_volume_action
                .map(|(t, a)| (t, a.wpctl_commands(t))),
            Some((
                VolumeTarget::DefaultSink,
                vec![
                    vec![
                        "set-mute".to_string(),
                        "@DEFAULT_AUDIO_SINK@".to_string(),
                        "0".to_string()
                    ],
                    vec![
                        "set-volume".to_string(),
                        "@DEFAULT_AUDIO_SINK@".to_string(),
                        "0.420".to_string()
                    ],
                ]
            ))
        );

        // 4. Clicking speaker icon while audible at 0.42 mutes while preserving PipeWire scalar
        let _ = app.update(Message::ToggleVolumeMute);
        assert!(app.volume_muted);
        assert_eq!(
            app.pending_volume_action
                .map(|(t, a)| (t, a.wpctl_commands(t))),
            Some((
                VolumeTarget::DefaultSink,
                vec![vec![
                    "set-mute".to_string(),
                    "@DEFAULT_AUDIO_SINK@".to_string(),
                    "1".to_string()
                ]]
            ))
        );

        // 5. External PipeWire poll reporting Volume: 0.00 (unmuted) also unmutes in 1 click
        app.volume_apply_in_flight = None;
        app.volume_user_hold = None;
        let _ = app.update(Message::VolumePolled(
            VolumeTarget::DefaultSink,
            Some((0.0, false)),
        ));
        assert_eq!(app.volume_level, 0.0);
        assert!(!app.volume_muted);
        app.volume_apply_in_flight = Some(VolumeTarget::DefaultSink);
        let _ = app.update(Message::ToggleVolumeMute);
        assert!(!app.volume_muted);
        assert!((app.volume_level - 0.42).abs() < 1e-5);
    }

    #[test]
    fn test_volume_targets_virtual_sink_node_id_and_pactl_fallback() {
        // 1. Verify pactl volume & mute parsers across stereo, mono, unbalanced, >100%, 0%, and invalid inputs
        let stereo_out =
            "Volume: front-left: 47186 /  72% / -8.55 dB,   front-right: 47186 /  72% / -8.55 dB\n        balance 0.00\n";
        let v_stereo = parse_pactl_volume(stereo_out).expect("parse stereo pactl");
        assert!((v_stereo - (47_186.0 / 65_536.0)).abs() < 1e-4);

        let unbal_out =
            "Volume: front-left: 52429 /  80% / -5.81 dB,   front-right: 26214 /  40% / -23.88 dB\n";
        let v_unbal = parse_pactl_volume(unbal_out).expect("parse unbalanced pactl");
        assert!((v_unbal - (52_429.0 / 65_536.0)).abs() < 1e-4);

        assert_eq!(
            parse_pactl_volume("Volume: mono: 0 /   0% / -inf dB\n"),
            Some(0.0)
        );
        assert_eq!(
            parse_pactl_volume("Volume: front-left: 81920 / 125% / 5.81 dB\n"),
            Some(1.0)
        );
        assert_eq!(parse_pactl_volume("Failure: No such entity\n"), None);
        assert_eq!(parse_pactl_mute("Mute: yes\n"), Some(true));
        assert_eq!(parse_pactl_mute("Mute: no\n"), Some(false));
        assert_eq!(parse_pactl_mute(""), None);

        // 2. When streaming with node_id = Some(84), current_volume_target() targets PipeWireNode(84)
        let mut app = sample_test_app();
        app.snapshot.phase = SessionPhase::Streaming;
        app.snapshot.node_id = Some(84);
        assert_eq!(app.current_volume_target(), VolumeTarget::PipeWireNode(84));

        // Stale DefaultSink poll arriving after transition to PipeWireNode(84) MUST be ignored!
        app.volume_level = 0.88;
        app.volume_muted = false;
        let _ = app.update(Message::VolumePolled(
            VolumeTarget::DefaultSink,
            Some((0.15, true)),
        ));
        assert!((app.volume_level - 0.88).abs() < 1e-5);
        assert!(!app.volume_muted);

        // Matching PipeWireNode(84) poll updates volume cleanly
        let _ = app.update(Message::VolumePolled(
            VolumeTarget::PipeWireNode(84),
            Some((0.64, false)),
        ));
        assert!((app.volume_level - 0.64).abs() < 1e-5);

        // Non-streaming phase falls back to DefaultSink even if node_id were populated
        app.snapshot.phase = SessionPhase::Stopping;
        assert_eq!(app.current_volume_target(), VolumeTarget::DefaultSink);

        // 3. Verify wpctl primary path targets exact node ID ("84")
        let mut wp_calls: Vec<(String, Vec<String>)> = Vec::new();
        let polled_wp = poll_volume_with_runner(VolumeTarget::PipeWireNode(84), |prog, args| {
            wp_calls.push((
                prog.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            Some("Volume: 0.55\n".to_string())
        });
        assert_eq!(polled_wp, Some((0.55, false)));
        assert_eq!(
            wp_calls,
            vec![(
                "wpctl".to_string(),
                vec!["get-volume".to_string(), "84".to_string()]
            )]
        );

        let mut wp_apply_calls: Vec<(String, Vec<String>)> = Vec::new();
        assert!(apply_volume_with_runner(
            PendingVolumeAction::SetScalar { level: 0.42 },
            VolumeTarget::PipeWireNode(84),
            |prog, args| {
                wp_apply_calls.push((
                    prog.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect(),
                ));
                Some(String::new())
            }
        ));
        assert_eq!(
            wp_apply_calls,
            vec![
                (
                    "wpctl".to_string(),
                    vec!["set-mute".to_string(), "84".to_string(), "0".to_string()]
                ),
                (
                    "wpctl".to_string(),
                    vec![
                        "set-volume".to_string(),
                        "84".to_string(),
                        "0.420".to_string()
                    ]
                ),
            ]
        );

        // 4. Verify pactl fallback when wpctl is absent (streaming -> throwbeam_virtual_sink; idle -> @DEFAULT_SINK@)
        let mut pa_poll_calls: Vec<(String, Vec<String>)> = Vec::new();
        let polled_pa = poll_volume_with_runner(VolumeTarget::PipeWireNode(84), |prog, args| {
            pa_poll_calls.push((
                prog.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            if prog == "wpctl" {
                return None;
            }
            match args.first().copied() {
                Some("get-sink-volume") => {
                    Some("Volume: front-left: 32768 / 50% / -18.06 dB\n".to_string())
                }
                Some("get-sink-mute") => Some("Mute: yes\n".to_string()),
                _ => None,
            }
        });
        assert_eq!(polled_pa, Some((0.5, true)));
        assert_eq!(
            pa_poll_calls,
            vec![
                (
                    "wpctl".to_string(),
                    vec!["get-volume".to_string(), "84".to_string()]
                ),
                (
                    "pactl".to_string(),
                    vec![
                        "get-sink-volume".to_string(),
                        THROWBEAM_VIRTUAL_SINK_NAME.to_string()
                    ]
                ),
                (
                    "pactl".to_string(),
                    vec![
                        "get-sink-mute".to_string(),
                        THROWBEAM_VIRTUAL_SINK_NAME.to_string()
                    ]
                ),
            ]
        );

        let mut pa_apply_calls: Vec<(String, Vec<String>)> = Vec::new();
        assert!(apply_volume_with_runner(
            PendingVolumeAction::SetScalar { level: 0.73 },
            VolumeTarget::DefaultSink,
            |prog, args| {
                pa_apply_calls.push((
                    prog.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect(),
                ));
                if prog == "wpctl" {
                    None
                } else {
                    Some(String::new())
                }
            }
        ));
        assert_eq!(
            pa_apply_calls,
            vec![
                (
                    "wpctl".to_string(),
                    vec![
                        "set-mute".to_string(),
                        "@DEFAULT_AUDIO_SINK@".to_string(),
                        "0".to_string()
                    ]
                ),
                (
                    "pactl".to_string(),
                    vec![
                        "set-sink-mute".to_string(),
                        "@DEFAULT_SINK@".to_string(),
                        "0".to_string()
                    ]
                ),
                (
                    "pactl".to_string(),
                    vec![
                        "set-sink-volume".to_string(),
                        "@DEFAULT_SINK@".to_string(),
                        "73%".to_string()
                    ]
                ),
            ]
        );

        // 5. Strict cross-sink isolation: when PipeWireNode(84) vanishes mid-teardown, neither
        //    poll_volume_with_runner nor apply_volume_with_runner may EVER fall back to @DEFAULT_AUDIO_SINK@!
        let mut teardown_calls: Vec<(String, Vec<String>)> = Vec::new();
        let res_poll_missing =
            poll_volume_with_runner(VolumeTarget::PipeWireNode(84), |prog, args| {
                teardown_calls.push((
                    prog.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect(),
                ));
                None
            });
        assert_eq!(res_poll_missing, None);
        assert!(
            !teardown_calls
                .iter()
                .any(|(_, a)| a.iter().any(|x| x.contains("DEFAULT"))),
            "PipeWireNode poll must never query @DEFAULT_AUDIO_SINK@/@DEFAULT_SINK@: {teardown_calls:?}"
        );

        let mut teardown_apply_calls: Vec<(String, Vec<String>)> = Vec::new();
        let res_apply_missing = apply_volume_with_runner(
            PendingVolumeAction::SetScalar { level: 1.0 },
            VolumeTarget::PipeWireNode(84),
            |prog, args| {
                teardown_apply_calls.push((
                    prog.to_string(),
                    args.iter().map(|s| (*s).to_string()).collect(),
                ));
                None
            },
        );
        assert!(!res_apply_missing);
        assert!(
            !teardown_apply_calls
                .iter()
                .any(|(_, a)| a.iter().any(|x| x.contains("DEFAULT"))),
            "PipeWireNode apply must never mutate @DEFAULT_AUDIO_SINK@/@DEFAULT_SINK@: {teardown_apply_calls:?}"
        );

        // 6. Target-scoped hold & pending_volume_action across sink switches:
        //    Dragging ThrowBeam slider to 1.0 while apply is in flight and immediately stopping
        //    must NOT write 1.0 to DefaultSink on VolumeApplied, and must accept DefaultSink's poll!
        let mut app2 = sample_test_app();
        app2.snapshot.phase = SessionPhase::Streaming;
        app2.snapshot.node_id = Some(84);
        app2.volume_apply_in_flight = Some(VolumeTarget::PipeWireNode(84));
        let _ = app2.update(Message::VolumeChanged(1.0));
        assert_eq!(
            app2.pending_volume_action,
            Some((
                VolumeTarget::PipeWireNode(84),
                PendingVolumeAction::SetScalar { level: 1.0 }
            ))
        );

        // Stream stops -> active target becomes DefaultSink
        app2.snapshot.phase = SessionPhase::Idle;
        app2.snapshot.node_id = None;
        assert_eq!(app2.current_volume_target(), VolumeTarget::DefaultSink);

        // Completing the in-flight apply drops the stale PipeWireNode(84) pending action
        let _ = app2.update(Message::VolumeApplied);
        assert!(app2.pending_volume_action.is_none());
        assert!(app2.volume_apply_in_flight.is_none());

        // Even though volume_user_hold on PipeWireNode(84) has ~800ms remaining, DefaultSink's
        // poll updates volume_level & volume_muted immediately!
        let _ = app2.update(Message::VolumePolled(
            VolumeTarget::DefaultSink,
            Some((0.22, true)),
        ));
        assert!((app2.volume_level - 0.22).abs() < 1e-5);
        assert!(app2.volume_muted);
    }

    #[test]
    fn test_discovery_state_transitions_inflight_dedup_and_open_debounce() {
        let mut app = sample_test_app();
        let t0 = Instant::now();

        // 1. Initial scan enters Scanning and marks discovery_in_flight
        let _ = app.start_discovery_scan(t0);
        assert_eq!(app.discovery_state, DiscoveryState::Scanning);
        assert!(app.discovery_in_flight);
        assert_eq!(app.last_discovery_started, Some(t0));

        // 2. Clicking Refresh again while in flight is deduplicated (does NOT restart/stack scan)
        let t_dup = t0 + Duration::from_millis(200);
        let _ = app.start_discovery_scan(t_dup);
        assert!(app.discovery_in_flight);
        assert_eq!(app.last_discovery_started, Some(t0));
        assert!(!app.should_trigger_debounced_discovery(t_dup));

        // 3. Completing empty sweep transitions Scanning -> Ready (never stuck on "Searching…")
        let _ = app.update(Message::DiscoveryUpdated(Ok(Vec::new())));
        assert!(!app.discovery_in_flight);
        assert_eq!(app.discovery_state, DiscoveryState::Ready);
        assert!(app.discovered_devices.is_empty());
        let completed_at = app
            .last_discovery_completed
            .expect("completed timestamp recorded");

        // 4. Opening Inspector within 3 s cooldown does NOT trigger a redundant scan
        assert!(!app.should_trigger_debounced_discovery(completed_at + Duration::from_secs(2)));

        // 5. Opening Inspector at/after >= 3 s cooldown triggers a fresh scan
        let t_after_cooldown = completed_at + Duration::from_secs(3);
        assert!(app.should_trigger_debounced_discovery(t_after_cooldown));
        let _ = app.maybe_refresh_discovery_on_open(t_after_cooldown);
        assert!(app.discovery_in_flight);
        assert_eq!(app.discovery_state, DiscoveryState::Scanning);

        // 6. When a previously-found device exists and both backends error, device is preserved
        //    while discovery_state transitions cleanly to Error(msg)
        let tv = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            50,
            DiscoverySource::MdnsMulticast,
        );
        app.discovered_devices.push(tv);
        let _ = app.update(Message::DiscoveryUpdated(Err(
            "mDNS: network down; Avahi: dbus offline".to_string(),
        )));
        assert!(!app.discovery_in_flight);
        assert_eq!(
            app.discovery_state,
            DiscoveryState::Error("mDNS: network down; Avahi: dbus offline".to_string())
        );
        assert_eq!(app.discovered_devices.len(), 1);
    }

    #[test]
    fn test_two_miss_eviction_policy_protects_idle_devices_from_single_empty_sweep() {
        let tv = sample_device(
            "AA:BB:CC:DD:EE:10",
            "Living Room",
            50,
            DiscoverySource::MdnsMulticast,
        );
        let direct_tv = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Bedroom TV",
            51,
            DiscoverySource::DirectIpGetInfo,
        );
        let active_tv = sample_device(
            "AA:BB:CC:DD:EE:02",
            "Studio TV",
            52,
            DiscoverySource::MdnsMulticast,
        );

        let mut misses = BTreeMap::new();
        let list = merge_discovered_devices_with_misses(
            &[],
            &mut misses,
            vec![tv.clone(), direct_tv.clone(), active_tv.clone()],
            Some(active_tv.id.as_str()),
        );
        assert_eq!(list.len(), 3);
        assert!(misses.is_empty());

        // Sweep 1 missed (e.g. RFC 6762 §6.2 1-2s rate-limit): idle TV stays visible (miss = 1)
        let after_miss_1 = merge_discovered_devices_with_misses(
            &list,
            &mut misses,
            Vec::new(),
            Some(active_tv.id.as_str()),
        );
        assert_eq!(after_miss_1.len(), 3);
        assert_eq!(misses.get("AA:BB:CC:DD:EE:10"), Some(&1));

        // Seen again resets miss count to 0
        let after_reseen = merge_discovered_devices_with_misses(
            &after_miss_1,
            &mut misses,
            vec![tv.clone()],
            Some(active_tv.id.as_str()),
        );
        assert_eq!(after_reseen.len(), 3);
        assert!(!misses.contains_key("AA:BB:CC:DD:EE:10"));

        // Two consecutive misses evict ONLY the idle mDNS TV while keeping Direct-IP & active TV
        let miss_again_1 = merge_discovered_devices_with_misses(
            &after_reseen,
            &mut misses,
            Vec::new(),
            Some(active_tv.id.as_str()),
        );
        assert_eq!(miss_again_1.len(), 3);
        assert_eq!(misses.get("AA:BB:CC:DD:EE:10"), Some(&1));

        let miss_again_2 = merge_discovered_devices_with_misses(
            &miss_again_1,
            &mut misses,
            Vec::new(),
            Some(active_tv.id.as_str()),
        );
        assert_eq!(miss_again_2.len(), 2);
        assert!(!miss_again_2.iter().any(|d| d.id == tv.id));
        assert!(miss_again_2.iter().any(|d| d.id == direct_tv.id));
        assert!(miss_again_2.iter().any(|d| d.id == active_tv.id));
        assert!(misses.is_empty());
    }

    #[test]
    fn test_combine_avahi_and_mdns_merges_richer_fields_and_tolerates_partial_failure() {
        use std::net::Ipv6Addr;

        // Avahi record has lowercase MAC, friendly name, AppleTV model, IPv6, and source_version
        let mut from_avahi = sample_device(
            "aa:bb:cc:dd:ee:01",
            "Living Room",
            50,
            DiscoverySource::MdnsMulticast,
        );
        from_avahi.ip = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        from_avahi.features = AirPlayFeatures(AirPlayFeatures::AUDIO);
        from_avahi.source_version = Some("1005.13.2".to_string());

        // Native mDNS record has 12-hex MAC, IPv4, Unknown model, weak name, richer features + pk
        let mut from_mdns = sample_device(
            "AABBCCDDEE01",
            "Wireless Display",
            50,
            DiscoverySource::MdnsMulticast,
        );
        from_mdns.model = "Unknown".to_string();
        from_mdns.features = AirPlayFeatures(
            AirPlayFeatures::SCREEN_MIRRORING
                | AirPlayFeatures::SUPPORTS_COREUTILS_PAIRING
                | AirPlayFeatures::SUPPORTS_PTP,
        );
        from_mdns.public_key_hex = Some("ab".repeat(32));

        // macOS computer where model only appears in Avahi must be poisoned & filtered out
        let mut mac_mdns = sample_device(
            "AA:BB:CC:DD:EE:09",
            "Desk",
            62,
            DiscoverySource::MdnsMulticast,
        );
        mac_mdns.model = "Unknown".to_string();
        let mut mac_avahi = mac_mdns.clone();
        mac_avahi.model = "Mac14,2".to_string();

        let merged = combine_discovery_backends(
            Ok(vec![from_mdns.clone(), mac_mdns]),
            Ok(vec![from_avahi.clone(), mac_avahi]),
        )
        .expect("combined discovery succeeds");
        assert_eq!(merged.len(), 1);
        let tv = &merged[0];
        assert_eq!(tv.id, "AA:BB:CC:DD:EE:01");
        assert_eq!(tv.name, "Living Room");
        assert_eq!(tv.model, "AppleTV11,1");
        assert_eq!(tv.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert!(tv.features.supports_screen_mirroring());
        assert!(tv.features.supports_audio());
        assert!(tv.features.supports_ptp());
        assert_eq!(tv.source_version.as_deref(), Some("1005.13.2"));
        assert!(tv.public_key_hex.is_some());

        // Single backend error + other backend Ok(empty) => Ok(empty)
        let ok_empty =
            combine_discovery_backends(Err(CoreError::Network("ufw".to_string())), Ok(Vec::new()))
                .expect("one backend succeeding should not error");
        assert!(ok_empty.is_empty());

        // Single backend error + other backend Ok(tv) => Ok([tv])
        let ok_one = combine_discovery_backends(
            Ok(vec![from_mdns]),
            Err(CoreError::Network("avahi stopped".to_string())),
        )
        .expect("mdns succeeds despite avahi failure");
        assert_eq!(ok_one.len(), 1);

        // Both backends failing => Err
        let both_err = combine_discovery_backends(
            Err(CoreError::Network("mdns fail".to_string())),
            Err(CoreError::Network("avahi fail".to_string())),
        )
        .expect_err("both failing must surface error");
        assert!(both_err.contains("mdns fail"));
        assert!(both_err.contains("avahi fail"));
    }

    #[test]
    fn test_fresh_sweep_updates_dhcp_ip_and_renamed_display_without_reverting_to_prev() {
        let mut prev = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            50,
            DiscoverySource::MdnsMulticast,
        );
        prev.host_name = "Living-Room.local".to_string();
        prev.max_display_mode = Some((1920, 1080, 60));
        prev.realtime_audio_formats = 0x10_0000;

        let mut fresh = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Media Room",
            77,
            DiscoverySource::MdnsMulticast,
        );
        fresh.host_name = "Media-Room.local".to_string();
        fresh.port = 7001;
        fresh.max_display_mode = None;
        fresh.realtime_audio_formats = 0;

        let mut misses = BTreeMap::new();
        let merged = merge_discovered_devices_with_misses(&[prev], &mut misses, vec![fresh], None);
        assert_eq!(merged.len(), 1);
        let updated = &merged[0];
        assert_eq!(updated.id, "AA:BB:CC:DD:EE:01");
        assert_eq!(updated.name, "Media Room");
        assert_eq!(updated.host_name, "Media-Room.local");
        assert_eq!(updated.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)));
        assert_eq!(updated.port, 7001);
        // Capabilities learned previously are still preserved across sweeps
        assert_eq!(updated.max_display_mode, Some((1920, 1080, 60)));
        assert_eq!(updated.realtime_audio_formats, 0x10_0000);
    }

    struct TempIpcDir(PathBuf);

    impl TempIpcDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "throwbeam_ipc_test_{}_{tag}_{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            Self(dir)
        }

        fn sock_path(&self) -> PathBuf {
            self.0.join("gui.sock")
        }
    }

    impl Drop for TempIpcDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_single_instance_secondary_forwards_show_controls_to_primary() {
        let temp_dir = TempIpcDir::new("fwd");
        let sock_path = temp_dir.sock_path();

        let primary = match acquire_single_instance_at(&sock_path, false) {
            Ok(SingleInstanceAcquire::Primary(p)) => p,
            Ok(SingleInstanceAcquire::ActivatedExisting) => {
                panic!("fresh isolated socket must acquire Primary, not ActivatedExisting")
            }
            Err(err) => panic!("primary single-instance acquire failed: {err}"),
        };

        let dir_mode = std::fs::metadata(&temp_dir.0)
            .expect("ipc parent dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let sock_mode = std::fs::metadata(&sock_path)
            .expect("ipc socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);

        let (tray_tx, mut tray_rx) = mpsc::unbounded_channel();
        spawn_single_instance_ipc_listener(primary.listener, tray_tx);

        // Secondary with open_inspector = false (PING) activates without opening Controls
        let ping_res = acquire_single_instance_at(&sock_path, false)
            .expect("secondary PING should activate existing primary");
        assert!(matches!(ping_res, SingleInstanceAcquire::ActivatedExisting));
        assert!(
            tray_rx.try_recv().is_err(),
            "PING must not enqueue TrayCommand::OpenInspector"
        );

        // Secondary with open_inspector = true (SHOW_CONTROLS) returns ActivatedExisting and forwards OpenInspector
        let show_res = acquire_single_instance_at(&sock_path, true)
            .expect("secondary SHOW_CONTROLS should activate existing primary");
        assert!(matches!(show_res, SingleInstanceAcquire::ActivatedExisting));

        let cmd = tray_rx
            .try_recv()
            .expect("primary listener must enqueue TrayCommand::OpenInspector before replying OK");
        assert!(matches!(
            cmd,
            TrayCommand::OpenInspector { xdg_token: None }
        ));

        // Secondary with --lang es --controls forwards SetLocale(Es) followed by OpenInspector
        let lang_res = acquire_single_instance_at_with_locale(&sock_path, true, Some(Locale::Es))
            .expect("secondary SHOW_CONTROLS with locale should activate existing primary");
        assert!(matches!(lang_res, SingleInstanceAcquire::ActivatedExisting));
        assert!(matches!(
            tray_rx.try_recv().expect("SetLocale forwarded"),
            TrayCommand::SetLocale(Locale::Es)
        ));
        assert!(matches!(
            tray_rx.try_recv().expect("OpenInspector forwarded"),
            TrayCommand::OpenInspector { xdg_token: None }
        ));

        // Dropping owning primary guard cleans up the socket file
        drop(primary.guard);
        assert!(
            !sock_path.exists(),
            "SingleInstanceGuard drop must remove socket file"
        );
    }

    #[test]
    fn test_single_instance_recovers_from_stale_socket_file() {
        let temp_dir = TempIpcDir::new("stale");
        let sock_path = temp_dir.sock_path();
        std::fs::create_dir_all(&temp_dir.0).expect("create isolated test dir");

        // Pre-create a dead bound-and-dropped socket path simulating a prior crash
        {
            let _dead_listener =
                UnixListener::bind(&sock_path).expect("bind simulated stale socket");
        }
        assert!(
            sock_path.exists(),
            "stale socket file should remain on disk after listener drop"
        );

        let primary = match acquire_single_instance_at(&sock_path, true) {
            Ok(SingleInstanceAcquire::Primary(p)) => p,
            Ok(SingleInstanceAcquire::ActivatedExisting) => {
                panic!("stale socket must be replaced by a new Primary, not ActivatedExisting")
            }
            Err(err) => panic!("expected recovery from stale socket, got: {err}"),
        };
        assert!(sock_path.exists(), "recovered primary socket must exist");

        let sock_mode = std::fs::metadata(&sock_path)
            .expect("recovered socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);

        drop(primary.guard);
        drop(primary.listener);
        assert!(
            !sock_path.exists(),
            "SingleInstanceGuard drop must remove recovered socket file"
        );
    }

    #[test]
    fn test_cli_args_lang_override_and_validation() {
        let to_vec =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_string()).collect() };

        assert_eq!(
            parse_cli_args(&to_vec(&[])),
            Ok(CliAction::Run(CliArgs {
                open_inspector: false,
                start_in_background: false,
                locale_override: None,
            }))
        );
        assert_eq!(
            parse_cli_args(&to_vec(&["--background"])),
            Ok(CliAction::Run(CliArgs {
                open_inspector: false,
                start_in_background: true,
                locale_override: None,
            }))
        );
        assert_eq!(
            parse_cli_args(&to_vec(&["--tray"])),
            Ok(CliAction::Run(CliArgs {
                open_inspector: false,
                start_in_background: true,
                locale_override: None,
            }))
        );
        assert_eq!(
            parse_cli_args(&to_vec(&["--background", "--lang", "fr"])),
            Ok(CliAction::Run(CliArgs {
                open_inspector: false,
                start_in_background: true,
                locale_override: Some(Locale::Fr),
            }))
        );
        assert_eq!(
            parse_cli_args(&to_vec(&["--lang", "es", "--controls"])),
            Ok(CliAction::Run(CliArgs {
                open_inspector: true,
                start_in_background: false,
                locale_override: Some(Locale::Es),
            }))
        );
        assert_eq!(
            parse_cli_args(&to_vec(&["--inspector", "--lang=de"])),
            Ok(CliAction::Run(CliArgs {
                open_inspector: true,
                start_in_background: false,
                locale_override: Some(Locale::De),
            }))
        );
        assert_eq!(
            parse_cli_args(&to_vec(&["--lang=zh_CN.UTF-8"])),
            Ok(CliAction::Run(CliArgs {
                open_inspector: false,
                start_in_background: false,
                locale_override: Some(Locale::Zh),
            }))
        );
        assert_eq!(parse_cli_args(&to_vec(&["--help"])), Ok(CliAction::Help));
        assert_eq!(parse_cli_args(&to_vec(&["-V"])), Ok(CliAction::Version));

        // Contradictory --background/--tray + --inspector/--controls rejected cleanly
        for pair in [
            &["--background", "--inspector"][..],
            &["--background", "--controls"][..],
            &["--tray", "--inspector"][..],
            &["--tray", "--controls"][..],
        ] {
            let err = parse_cli_args(&to_vec(pair))
                .expect_err("contradictory --background/--tray + --inspector/--controls must fail");
            assert!(
                err.contains("--background") && err.contains("--inspector"),
                "unexpected error message: {err}"
            );
        }

        // Invalid & missing --lang values surface clean errors
        assert!(parse_cli_args(&to_vec(&["--lang"])).is_err());
        assert!(parse_cli_args(&to_vec(&["--lang", "xx"])).is_err());
        assert!(parse_cli_args(&to_vec(&["--lang=C"])).is_err());
        assert!(parse_cli_args(&to_vec(&["--lang="])).is_err());
        assert!(parse_cli_args(&to_vec(&["--lang", "--controls"])).is_err());
        assert!(parse_cli_args(&to_vec(&["--lang", "--background"])).is_err());
    }

    #[test]
    fn test_single_instance_secondary_background_vs_normal_activation() {
        let temp_dir = TempIpcDir::new("bg_ipc");
        let sock_path = temp_dir.sock_path();

        let primary = match acquire_single_instance_at(&sock_path, false) {
            Ok(SingleInstanceAcquire::Primary(p)) => p,
            Ok(SingleInstanceAcquire::ActivatedExisting) => {
                panic!("fresh socket must become primary")
            }
            Err(err) => panic!("primary acquire failed: {err}"),
        };

        let (tray_tx, mut tray_rx) = mpsc::unbounded_channel();
        spawn_single_instance_ipc_listener(primary.listener, tray_tx);

        // 1. Secondary `--background` -> does NOT open inspector and sends no locale
        let bg_cli = match parse_cli_args(&["--background".to_string()]) {
            Ok(CliAction::Run(cli)) => cli,
            other => panic!("expected Run, got {other:?}"),
        };
        assert!(!single_instance_should_open_controls(&bg_cli));
        let res_bg = acquire_single_instance_at_with_locale(
            &sock_path,
            single_instance_should_open_controls(&bg_cli),
            bg_cli.locale_override,
        )
        .expect("secondary --background activates quietly");
        assert!(matches!(res_bg, SingleInstanceAcquire::ActivatedExisting));
        assert!(
            tray_rx.try_recv().is_err(),
            "secondary --background must NOT send OpenInspector or SetLocale"
        );

        // 2. Secondary `--background --lang fr` -> forwards SetLocale(Fr) ONLY, NO OpenInspector
        let bg_fr_cli = match parse_cli_args(&[
            "--background".to_string(),
            "--lang".to_string(),
            "fr".to_string(),
        ]) {
            Ok(CliAction::Run(cli)) => cli,
            other => panic!("expected Run, got {other:?}"),
        };
        assert!(!single_instance_should_open_controls(&bg_fr_cli));
        let res_bg_fr = acquire_single_instance_at_with_locale(
            &sock_path,
            single_instance_should_open_controls(&bg_fr_cli),
            bg_fr_cli.locale_override,
        )
        .expect("secondary --background --lang fr activates quietly");
        assert!(matches!(
            res_bg_fr,
            SingleInstanceAcquire::ActivatedExisting
        ));
        assert!(matches!(
            tray_rx.try_recv().expect("SetLocale(Fr) forwarded"),
            TrayCommand::SetLocale(Locale::Fr)
        ));
        assert!(
            tray_rx.try_recv().is_err(),
            "secondary --background --lang fr must NOT send OpenInspector"
        );

        // 3. Secondary normal launch (no flags) while --background primary is running -> opens Control Sheet
        let normal_cli = match parse_cli_args(&[]) {
            Ok(CliAction::Run(cli)) => cli,
            other => panic!("expected Run, got {other:?}"),
        };
        assert!(single_instance_should_open_controls(&normal_cli));
        let res_normal = acquire_single_instance_at_with_locale(
            &sock_path,
            single_instance_should_open_controls(&normal_cli),
            normal_cli.locale_override,
        )
        .expect("secondary normal launch opens Control Sheet");
        assert!(matches!(
            res_normal,
            SingleInstanceAcquire::ActivatedExisting
        ));
        assert!(matches!(
            tray_rx.try_recv().expect("OpenInspector forwarded"),
            TrayCommand::OpenInspector { xdg_token: None }
        ));

        drop(primary.guard);
    }

    #[test]
    fn test_background_boot_skips_auto_open_and_autostart_state_transitions() {
        // 1. Background boot when tray is unavailable: NEVER auto-opens Control Sheet, starts retry!
        let mut bg_app = sample_test_app();
        bg_app.start_in_background = true;
        bg_app.tray_available = false;
        let _ = bg_app.update(Message::BootCompleted {
            tray_available: false,
            tray_handle: None,
        });
        assert!(
            bg_app.windows.is_empty(),
            "--background boot must NEVER auto-open Control Sheet when tray is initially unavailable"
        );
        assert!(
            bg_app.tray_retry_active,
            "--background boot must arm bounded background tray retry when tray is unavailable"
        );

        // Exhausting tray retry clears tray_retry_active without auto-opening a window
        let _ = bg_app.update(Message::TrayRetryCompleted(None));
        assert!(!bg_app.tray_retry_active);
        assert!(bg_app.windows.is_empty());

        // 2. Normal (non-background) boot when tray is unavailable: preserves auto-opening Control Sheet!
        let mut normal_app = sample_test_app();
        normal_app.start_in_background = false;
        normal_app.tray_available = false;
        let _ = normal_app.update(Message::BootCompleted {
            tray_available: false,
            tray_handle: None,
        });
        assert!(
            normal_app.has_inspector_window(),
            "normal launch without tray must preserve auto-opening Control Sheet"
        );
        assert!(!normal_app.tray_retry_active);

        // 3. Autostart async state machine (busy -> ok / busy -> err) without touching ~/.config/autostart
        let mut app = sample_test_app();
        assert!(!app.autostart_enabled);
        assert!(!app.autostart_busy);
        assert!(app.autostart_error.is_none());

        let _ = app.update(Message::SetAutostart(true));
        assert!(app.autostart_busy);
        assert!(app.autostart_error.is_none());

        let _ = app.update(Message::AutostartUpdated(Ok(AutostartState {
            enabled: true,
            backend: throwbeam_linux::AutostartBackend::XdgDesktopFile,
        })));
        assert!(!app.autostart_busy);
        assert!(app.autostart_enabled);
        assert!(app.autostart_error.is_none());

        let _ = app.update(Message::Tray(TrayCommand::SetAutostart(false)));
        assert!(app.autostart_busy);
        let _ = app.update(Message::AutostartUpdated(Err(
            "Desktop portal denied permission".to_string(),
        )));
        assert!(!app.autostart_busy);
        assert!(
            app.autostart_enabled,
            "failed toggle must preserve previous confirmed autostart_enabled state"
        );
        assert_eq!(
            app.autostart_error.as_deref(),
            Some("Desktop portal denied permission")
        );
    }

    #[tokio::test]
    async fn test_retry_attach_tray_with_succeeds_cancels_and_exhausts() {
        // 1. Succeeds on the 3rd attempt (simulating GNOME Shell AppIndicator loading after login)
        let (_quit_tx, quit_rx) = tokio::sync::watch::channel(false);
        let mut checks = 0usize;
        let mut spawns = 0usize;
        let attached = retry_attach_tray_with(
            Duration::from_millis(1),
            10,
            quit_rx,
            || {
                checks += 1;
                let ready = checks >= 3;
                async move { ready }
            },
            || {
                spawns += 1;
                async move { Ok::<u32, String>(42) }
            },
        )
        .await;
        assert_eq!(attached, Some(42));
        assert_eq!(checks, 3);
        assert_eq!(spawns, 1);

        // 2. Stops promptly when quit signal fires
        let (quit_tx2, quit_rx2) = tokio::sync::watch::channel(false);
        let _ = quit_tx2.send(true);
        let mut checks2 = 0usize;
        let cancelled = retry_attach_tray_with(
            Duration::from_secs(60),
            30,
            quit_rx2,
            || {
                checks2 += 1;
                async { true }
            },
            || async { Ok::<u32, String>(99) },
        )
        .await;
        assert_eq!(cancelled, None);
        assert_eq!(checks2, 0);

        // 3. Exhausts cleanly after max_attempts when StatusNotifierWatcher never appears
        let (_quit_tx3, quit_rx3) = tokio::sync::watch::channel(false);
        let mut checks3 = 0usize;
        let exhausted = retry_attach_tray_with(
            Duration::from_millis(1),
            4,
            quit_rx3,
            || {
                checks3 += 1;
                async { false }
            },
            || async { Ok::<u32, String>(1) },
        )
        .await;
        assert_eq!(exhausted, None);
        assert_eq!(checks3, 4);
    }

    #[test]
    fn test_tray_set_locale_updates_app_locale_and_window_titles() {
        let mut app = sample_test_app();
        let pin_id = window::Id::unique();
        let ip_id = window::Id::unique();
        app.windows.insert(
            pin_id,
            WindowKind::PinModal {
                device_name: "Living Room".to_string(),
            },
        );
        app.windows.insert(ip_id, WindowKind::DirectIpModal);

        assert_eq!(app.locale, Locale::En);
        assert_eq!(app.title(pin_id), "ThrowBeam — Pair Living Room");
        assert_eq!(app.title(ip_id), "ThrowBeam — Connect to Display");

        let _ = app.update(Message::Tray(TrayCommand::SetLocale(Locale::Es)));
        assert_eq!(app.locale, Locale::Es);
        assert_eq!(app.title(pin_id), "ThrowBeam — Vincular Living Room");
        assert_eq!(app.title(ip_id), "ThrowBeam — Conectar a pantalla");

        let _ = app.update(Message::Tray(TrayCommand::SetLocale(Locale::Ja)));
        assert_eq!(app.locale, Locale::Ja);
        assert_eq!(app.title(pin_id), "ThrowBeam — Living Room とペアリング");
        assert_eq!(app.title(ip_id), "ThrowBeam — ディスプレイに接続");
    }

    #[test]
    fn test_discovery_retains_audio_only_speakers_while_excluding_macos_and_unsupported() {
        let tv = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            55,
            DiscoverySource::MdnsMulticast,
        );
        let mut speaker = sample_device(
            "AA:BB:CC:DD:EE:40",
            "Kitchen Speaker",
            60,
            DiscoverySource::MdnsMulticast,
        );
        speaker.model = "AudioAccessory5,1".to_string();
        speaker.features = AirPlayFeatures(
            AirPlayFeatures::AUDIO
                | AirPlayFeatures::AUDIO_ALAC
                | AirPlayFeatures::SUPPORTS_COREUTILS_PAIRING,
        );
        assert!(speaker.is_audio_only());
        assert!(speaker.is_supported_receiver());

        let mut laptop = sample_device(
            "AA:BB:CC:DD:EE:09",
            "Studio-Laptop",
            62,
            DiscoverySource::MdnsMulticast,
        );
        laptop.model = "Mac14,2".to_string();

        let mut unsupported = sample_device(
            "AA:BB:CC:DD:EE:99",
            "Printer",
            63,
            DiscoverySource::MdnsMulticast,
        );
        unsupported.model = "Unknown".to_string();
        unsupported.features = AirPlayFeatures(0);

        let combined = combine_discovery_backends(
            Ok(vec![tv.clone(), speaker.clone(), laptop, unsupported]),
            Ok(Vec::new()),
        )
        .expect("combined discovery");
        assert_eq!(combined.len(), 2);
        assert!(combined.iter().any(|d| d.id == tv.id));
        assert!(combined
            .iter()
            .any(|d| d.id == speaker.id && d.is_audio_only()));

        // Existing audio-only speaker survives subsequent sweep merges cleanly
        let merged = merge_discovered_devices(&combined, vec![speaker.clone()], None);
        assert_eq!(merged.len(), 2);
        assert!(merged.iter().any(|d| d.id == speaker.id));
    }

    #[test]
    fn test_direct_ip_probe_accepts_audio_only_speaker_and_rejects_unsupported() {
        let mut app = sample_test_app();
        let modal_id = window::Id::unique();
        app.windows.insert(modal_id, WindowKind::DirectIpModal);

        // 1. Device advertising neither screen mirroring nor audio is rejected with localized copy
        let mut unsupported = sample_device(
            "AA:BB:CC:DD:EE:70",
            "Mystery Box",
            70,
            DiscoverySource::DirectIpGetInfo,
        );
        unsupported.features = AirPlayFeatures(0);
        let _ = app.update(Message::DirectIpProbeResult(Ok(unsupported)));
        assert_eq!(
            app.direct_ip_error.as_deref(),
            Some("Mystery Box does not advertise screen mirroring or audio streaming.")
        );
        assert!(app.discovered_devices.is_empty());
        assert!(app.windows.contains_key(&modal_id));

        // 2. Audio-only speaker is accepted, added to list, closes modal, and promotes mode to AudioOnly
        let mut speaker = sample_device(
            "AA:BB:CC:DD:EE:71",
            "Kitchen Speaker",
            71,
            DiscoverySource::DirectIpGetInfo,
        );
        speaker.model = "AudioAccessory5,1".to_string();
        speaker.features = AirPlayFeatures(AirPlayFeatures::AUDIO | AirPlayFeatures::AUDIO_ALAC);
        let _ = app.update(Message::DirectIpProbeResult(Ok(speaker.clone())));
        assert!(app.direct_ip_error.is_none());
        assert_eq!(app.discovered_devices.len(), 1);
        assert_eq!(app.discovered_devices[0].id, speaker.id);
        assert_eq!(app.preferred_mode, CaptureModeChoice::AudioOnly);
        assert!(!app.windows.contains_key(&modal_id));
    }

    #[test]
    fn test_quality_preset_and_audio_only_volume_routing() {
        let mut app = sample_test_app();
        assert_eq!(app.quality_preset, StreamQualityPreset::Auto);
        let _ = app.update(Message::SelectQualityPreset(StreamQualityPreset::Hd60));
        assert_eq!(app.quality_preset, StreamQualityPreset::Hd60);

        // In active Audio-Only mode, volume changes route to remote AirPlay SET_PARAMETER without
        // mutating host @DEFAULT_AUDIO_SINK@ (`volume_apply_in_flight` stays None).
        app.snapshot.phase = SessionPhase::Streaming;
        app.snapshot.audio_only = true;
        app.snapshot.active_mode = CaptureModeChoice::AudioOnly;
        let _ = app.update(Message::VolumeChanged(0.55));
        assert!((app.volume_level - 0.55).abs() < 1e-5);
        assert!(app.volume_apply_in_flight.is_none());
        assert!(app.pending_volume_action.is_none());
    }

    #[test]
    fn test_single_instance_rejects_non_absolute_runtime_dir_and_non_socket_entries() {
        use std::os::unix::fs::symlink;

        // 1. Non-absolute / empty / missing XDG_RUNTIME_DIR must be rejected
        assert_eq!(single_instance_socket_path_from(None), None);
        assert_eq!(single_instance_socket_path_from(Some(OsStr::new(""))), None);
        assert_eq!(
            single_instance_socket_path_from(Some(OsStr::new("   "))),
            None
        );
        assert_eq!(
            single_instance_socket_path_from(Some(OsStr::new("relative/run"))),
            None
        );
        assert_eq!(
            single_instance_socket_path_from(Some(OsStr::new("./run/user/1000"))),
            None
        );
        assert_eq!(
            single_instance_socket_path_from(Some(OsStr::new("/run/user/1000"))),
            Some(PathBuf::from("/run/user/1000/throwbeam/gui.sock"))
        );

        // 2. Regular file at gui.sock must NOT be unlinked on ConnectionRefused
        let temp_reg = TempIpcDir::new("non_socket_file");
        std::fs::create_dir_all(&temp_reg.0).expect("create test dir");
        std::fs::set_permissions(&temp_reg.0, std::fs::Permissions::from_mode(0o755))
            .expect("set permissive initial mode");
        let reg_path = temp_reg.sock_path();
        std::fs::write(&reg_path, b"do not delete me").expect("write sentinel file");

        let err = acquire_single_instance_at(&reg_path, false)
            .err()
            .expect("must refuse to unlink regular file at gui.sock");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            reg_path.exists(),
            "regular file at gui.sock must remain untouched"
        );
        assert_eq!(
            std::fs::read(&reg_path).expect("read sentinel"),
            b"do not delete me"
        );
        // Parent directory mode was tightened to 0700 prior to bind/connect
        assert_eq!(
            std::fs::metadata(&temp_reg.0)
                .expect("parent dir meta")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // 3. Symlink (existing target AND dangling target) at gui.sock must be refused and preserved
        let temp_sym = TempIpcDir::new("non_socket_symlink");
        std::fs::create_dir_all(&temp_sym.0).expect("create symlink test dir");
        let target_file = temp_sym.0.join("victim.txt");
        std::fs::write(&target_file, b"keep").expect("write target");
        let sym_path = temp_sym.sock_path();
        symlink(&target_file, &sym_path).expect("create symlink at gui.sock");

        let err_sym = acquire_single_instance_at(&sym_path, false)
            .err()
            .expect("must refuse symlink at gui.sock");
        assert_eq!(err_sym.kind(), io::ErrorKind::InvalidInput);
        assert!(
            std::fs::symlink_metadata(&sym_path)
                .expect("symlink remains")
                .file_type()
                .is_symlink(),
            "symlink at gui.sock must not be unlinked"
        );
        assert!(target_file.exists());

        // Dangling symlink at gui.sock
        std::fs::remove_file(&target_file).expect("make symlink dangling");
        let err_dangling = acquire_single_instance_at(&sym_path, false)
            .err()
            .expect("must refuse dangling symlink at gui.sock");
        assert_eq!(err_dangling.kind(), io::ErrorKind::InvalidInput);
        assert!(std::fs::symlink_metadata(&sym_path)
            .expect("dangling symlink remains")
            .file_type()
            .is_symlink());
    }

    #[test]
    fn test_startup_locale_settings_toggles_and_forget_receiver_vault_cleanup() {
        // 1. CLI --lang beats saved settings, which beats env locale
        assert_eq!(
            resolve_startup_locale(Some(Locale::De), Some("es"), Locale::Fr),
            Locale::De
        );
        assert_eq!(
            resolve_startup_locale(None, Some("es"), Locale::Fr),
            Locale::Es
        );
        assert_eq!(resolve_startup_locale(None, None, Locale::Fr), Locale::Fr);

        // 2. Settings toggles update UserSettings in ThrowBeamApp cleanly
        let mut app = sample_test_app();
        assert!(!app.settings.require_verified_pairing);
        assert!(app.settings.stop_mirror_on_screen_lock);
        assert!(app.settings.inhibit_sleep_while_casting);
        assert!(app.settings.share_now_playing);

        let _ = app.update(Message::SetRequireVerifiedPairing(true));
        let _ = app.update(Message::SetStopMirrorOnScreenLock(false));
        let _ = app.update(Message::SetInhibitSleepWhileCasting(false));
        let _ = app.update(Message::SetShareNowPlaying(false));
        let _ = app.update(Message::SelectQualityPreset(StreamQualityPreset::FullHd30));
        let _ = app.update(Message::Tray(TrayCommand::SetLocale(Locale::Ja)));

        assert!(app.settings.require_verified_pairing);
        assert!(!app.settings.stop_mirror_on_screen_lock);
        assert!(!app.settings.inhibit_sleep_while_casting);
        assert!(!app.settings.share_now_playing);
        assert_eq!(
            app.settings.default_quality,
            Some(StreamQualityPreset::FullHd30)
        );
        assert_eq!(app.settings.language.as_deref(), Some("ja"));

        // 3. Forget Receiver removes both canonical ID and endpoint alias atomically at 0600
        let temp_dir = TempIpcDir::new("vault_forget");
        std::fs::create_dir_all(&temp_dir.0).expect("create vault dir");
        let vault_path = temp_dir.0.join("credentials.json");
        let mut vault = CredentialVault::default();
        vault.put(
            throwbeam_core::DeviceCredential {
                device_id: "AA:BB:CC:DD:EE:01".to_string(),
                device_name: "Living Room".to_string(),
                client_uuid: "client-1".to_string(),
                client_ltsk_hex: "aa".repeat(32),
                client_ltpk_hex: "bb".repeat(32),
                device_ltpk_hex: "cc".repeat(32),
                paired_at_unix: 1_700_000_000,
            },
            Some("192.168.1.50:7000"),
        );
        vault.save(&vault_path).expect("save initial vault");

        let (entries_before, keys_before) = load_paired_receivers_from_vault(&vault);
        assert_eq!(entries_before.len(), 1);
        assert_eq!(entries_before[0].display_name, "Living Room");
        assert!(keys_before.contains("AA:BB:CC:DD:EE:01"));
        assert!(keys_before.contains("192.168.1.50:7000"));

        let (removed, entries_after, keys_after) =
            forget_receiver_at(&vault_path, "AA:BB:CC:DD:EE:01", "192.168.1.50:7000")
                .expect("forget receiver");
        assert!(removed);
        assert!(entries_after.is_empty());
        assert!(keys_after.is_empty());

        let reloaded = CredentialVault::load(&vault_path).expect("reload vault");
        assert!(reloaded.is_empty());
        let mode = std::fs::symlink_metadata(&vault_path)
            .expect("vault metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn test_forget_receiver_error_and_not_found_never_emit_forgotten_notice() {
        let mut app = sample_test_app();
        let initial_entry = PairedReceiverEntry {
            device_id: "AA:BB:CC:DD:EE:01".to_string(),
            endpoint_alias: "192.168.1.50:7000".to_string(),
            display_name: "Living Room".to_string(),
        };
        app.paired_receivers = vec![initial_entry.clone()];
        app.paired_device_keys
            .insert("AA:BB:CC:DD:EE:01".to_string());

        // 1. Vault path lookup failure -> ForgetReceiverOutcome::Failed, preserves paired list,
        //    sets ForgetReceiverFailed (NEVER green ReceiverForgotten)
        let (outcome_path_err, state_path_err) = run_forget_receiver_at(
            Err(CoreError::InvalidArgument(
                "refusing symlink vault dir".to_string(),
            )),
            "AA:BB:CC:DD:EE:01",
            "192.168.1.50:7000",
            "Living Room",
        );
        assert_eq!(
            outcome_path_err,
            ForgetReceiverOutcome::Failed {
                device_name: "Living Room".to_string(),
            }
        );
        assert!(state_path_err.is_none());

        app.engine
            .set_phase_for_test(SessionPhase::Error("identity mismatch".to_string()));
        app.engine.refresh_snapshot(&mut app.snapshot);
        let _ = app.update(Message::ReceiverForgetCompleted {
            outcome: outcome_path_err,
            paired_state: state_path_err,
        });
        assert_eq!(
            app.snapshot.status_notice,
            Some(StatusNotice::ForgetReceiverFailed {
                device_name: "Living Room".to_string(),
            })
        );
        assert!(matches!(app.snapshot.phase, SessionPhase::Error(_)));
        assert_eq!(app.paired_receivers, vec![initial_entry.clone()]);

        // 2. Unwritable/invalid vault path (directory instead of file) -> Failed, never green notice
        let temp_dir = TempIpcDir::new("vault_forget_err");
        std::fs::create_dir_all(&temp_dir.0).expect("create temp dir");
        let (outcome_io_err, state_io_err) = run_forget_receiver_at(
            Ok(temp_dir.0.clone()),
            "AA:BB:CC:DD:EE:01",
            "192.168.1.50:7000",
            "Living Room",
        );
        assert_eq!(
            outcome_io_err,
            ForgetReceiverOutcome::Failed {
                device_name: "Living Room".to_string(),
            }
        );
        assert!(state_io_err.is_none());

        let _ = app.update(Message::ReceiverForgetCompleted {
            outcome: outcome_io_err,
            paired_state: state_io_err,
        });
        assert_eq!(
            app.snapshot.status_notice,
            Some(StatusNotice::ForgetReceiverFailed {
                device_name: "Living Room".to_string(),
            })
        );
        assert_eq!(app.paired_receivers, vec![initial_entry]);

        // 3. Vault exists but target receiver is absent (Ok(false)) -> NotFound, never green notice
        let empty_vault_path = temp_dir.0.join("empty_vault.json");
        CredentialVault::default()
            .save(&empty_vault_path)
            .expect("save empty vault");
        let (outcome_missing, state_missing) = run_forget_receiver_at(
            Ok(empty_vault_path),
            "FF:EE:DD:CC:BB:AA",
            "192.168.1.99:7000",
            "Guest TV",
        );
        assert_eq!(outcome_missing, ForgetReceiverOutcome::NotFound);
        assert_eq!(state_missing, Some((Vec::new(), HashSet::new())));

        app.engine.set_status_notice(None);
        app.engine.refresh_snapshot(&mut app.snapshot);
        let _ = app.update(Message::ReceiverForgetCompleted {
            outcome: outcome_missing,
            paired_state: state_missing,
        });
        assert!(
            !matches!(
                app.snapshot.status_notice,
                Some(StatusNotice::ReceiverForgotten { .. })
            ),
            "Ok(false) must never emit green ReceiverForgotten notice"
        );
        assert!(app.paired_receivers.is_empty());
    }

    #[test]
    fn test_direct_ip_modal_blocks_metadata_invalid_scope_and_requires_non_lan_confirmation() {
        let mut app = sample_test_app();

        // 1. Cloud metadata IP (169.254.169.254) rejected outright without starting probe
        let _ = app.update(Message::DirectIpInputChanged("169.254.169.254".to_string()));
        let _ = app.update(Message::DirectIpSubmitted);
        assert!(!app.direct_ip_busy);
        assert_eq!(
            app.direct_ip_error.as_deref(),
            Some(Locale::En.direct_ip_error_cloud_metadata())
        );

        // 2. Unspecified / multicast / broadcast rejected outright
        for blocked in ["0.0.0.0", "224.0.0.251", "255.255.255.255"] {
            let _ = app.update(Message::DirectIpInputChanged(blocked.to_string()));
            let _ = app.update(Message::DirectIpSubmitted);
            assert!(!app.direct_ip_busy, "{blocked} must not start probe");
            assert_eq!(
                app.direct_ip_error.as_deref(),
                Some(Locale::En.direct_ip_error_invalid_scope())
            );
        }

        // 3. Public non-LAN IP blocked until Allow non-LAN IP toggle is explicitly enabled
        let _ = app.update(Message::DirectIpInputChanged("8.8.8.8".to_string()));
        let _ = app.update(Message::DirectIpSubmitted);
        assert!(!app.direct_ip_busy);
        assert_eq!(
            app.direct_ip_error.as_deref(),
            Some(Locale::En.direct_ip_error_non_lan_confirm_required())
        );

        let _ = app.update(Message::DirectIpAllowNonLanToggled(true));
        assert!(app.direct_ip_allow_non_lan);
        assert!(app.direct_ip_error.is_none());

        // Editing the IP resets allow_non_lan back to false so opt-in never carries over
        let _ = app.update(Message::DirectIpInputChanged("1.1.1.1".to_string()));
        assert!(!app.direct_ip_allow_non_lan);

        // Re-enabling allow_non_lan allows submission (sets direct_ip_busy = true)
        let _ = app.update(Message::DirectIpAllowNonLanToggled(true));
        let _ = app.update(Message::DirectIpSubmitted);
        assert!(app.direct_ip_busy);
        assert!(app.direct_ip_error.is_none());
    }

    #[test]
    fn test_select_capture_mode_normalized_id_retained_active_device_and_connecting_handoff() {
        // 1. Streaming AudioOnly -> Mirror with different MAC casing & compact hex in discovered_devices
        let mut app = sample_test_app();
        let atv_compact = sample_device(
            "aabbccddee01",
            "Living Room",
            55,
            DiscoverySource::MdnsMulticast,
        );
        app.discovered_devices = vec![atv_compact.clone()];
        app.preferred_mode = CaptureModeChoice::AudioOnly;
        app.engine.set_session_meta_for_test(
            SessionPhase::Streaming,
            Some("AA:BB:CC:DD:EE:01".to_string()),
            CaptureModeChoice::AudioOnly,
        );
        app.engine.refresh_snapshot(&mut app.snapshot);

        assert_eq!(
            app.resolve_active_device().map(|d| d.id),
            Some("aabbccddee01".to_string()),
            "resolve_active_device must match normalized MAC casing/format"
        );
        let _ = app.update(Message::SelectCaptureMode(
            CaptureModeChoice::PrimaryMonitor,
        ));
        assert_eq!(app.preferred_mode, CaptureModeChoice::PrimaryMonitor);
        assert_eq!(
            app.active_device.as_ref().map(|d| d.id.as_str()),
            Some("aabbccddee01"),
            "AudioOnly -> PrimaryMonitor via normalized ID must invoke cast_or_switch_mode and retain active_device"
        );

        // 2. Temporary mDNS eviction (discovered_devices empty): retained active_device fallback works!
        let mut app_fb = sample_test_app();
        let atv = sample_device(
            "AA:BB:CC:DD:EE:02",
            "Bedroom TV",
            56,
            DiscoverySource::MdnsMulticast,
        );
        let _ = app_fb.cast_or_switch_mode(atv.clone(), CaptureModeChoice::AudioOnly);
        assert_eq!(
            app_fb.active_device.as_ref().map(|d| d.id.as_str()),
            Some("AA:BB:CC:DD:EE:02")
        );
        app_fb.discovered_devices.clear();
        app_fb.engine.set_session_meta_for_test(
            SessionPhase::Streaming,
            Some("aa:bb:cc:dd:ee:02".to_string()),
            CaptureModeChoice::AudioOnly,
        );
        let _ = app_fb.update(Message::SelectCaptureMode(
            CaptureModeChoice::PrimaryMonitor,
        ));
        assert_eq!(
            app_fb.preferred_mode,
            CaptureModeChoice::PrimaryMonitor,
            "retained active_device fallback must allow AudioOnly -> Mirror even when discovered_devices is empty"
        );
        assert_eq!(
            app_fb.active_device.as_ref().map(|d| d.id.as_str()),
            Some("AA:BB:CC:DD:EE:02")
        );

        // 3. SelectCaptureMode during SessionPhase::Connecting also hands off cleanly!
        app_fb.preferred_mode = CaptureModeChoice::AudioOnly;
        app_fb.engine.set_session_meta_for_test(
            SessionPhase::Connecting,
            Some("AA:BB:CC:DD:EE:02".to_string()),
            CaptureModeChoice::AudioOnly,
        );
        let _ = app_fb.update(Message::SelectCaptureMode(
            CaptureModeChoice::Virtual1080p60,
        ));
        assert_eq!(
            app_fb.preferred_mode,
            CaptureModeChoice::Virtual1080p60,
            "SelectCaptureMode during Connecting must hand off AudioOnly -> Extend cleanly"
        );
        assert_eq!(
            app_fb.active_device.as_ref().map(|d| d.id.as_str()),
            Some("AA:BB:CC:DD:EE:02")
        );

        // 4. Audio-only receiver guard is preserved during both Streaming and Connecting even when
        //    only retained active_device is available (discovered_devices empty).
        let mut speaker = sample_device(
            "AA:BB:CC:DD:EE:40",
            "Kitchen Speaker",
            60,
            DiscoverySource::MdnsMulticast,
        );
        speaker.model = "AudioAccessory5,1".to_string();
        speaker.features = AirPlayFeatures(
            AirPlayFeatures::AUDIO
                | AirPlayFeatures::AUDIO_ALAC
                | AirPlayFeatures::SUPPORTS_COREUTILS_PAIRING,
        );
        assert!(speaker.is_audio_only());

        let mut app_spk = sample_test_app();
        let _ = app_spk.cast_or_switch_mode(speaker.clone(), CaptureModeChoice::AudioOnly);
        app_spk.discovered_devices.clear();
        for phase in [SessionPhase::Streaming, SessionPhase::Connecting] {
            app_spk.preferred_mode = CaptureModeChoice::AudioOnly;
            app_spk.engine.set_session_meta_for_test(
                phase,
                Some(speaker.id.clone()),
                CaptureModeChoice::AudioOnly,
            );
            let _ = app_spk.update(Message::SelectCaptureMode(
                CaptureModeChoice::PrimaryMonitor,
            ));
            assert_eq!(
                app_spk.preferred_mode,
                CaptureModeChoice::AudioOnly,
                "audio-only receiver must block switching to Mirror during Streaming and Connecting"
            );
        }

        // 5. EngineEvent::Stopped clears active_device ONLY when phase is Idle or Error(_)
        app_fb.engine.set_session_meta_for_test(
            SessionPhase::Connecting,
            Some(atv.id.clone()),
            CaptureModeChoice::PrimaryMonitor,
        );
        let _ = app_fb.update(Message::Engine(EngineEvent::Stopped));
        assert!(
            app_fb.active_device.is_some(),
            "Stopped while phase is Connecting must NOT clear active_device"
        );

        app_fb.engine.set_session_meta_for_test(
            SessionPhase::Idle,
            None,
            CaptureModeChoice::PrimaryMonitor,
        );
        let _ = app_fb.update(Message::Engine(EngineEvent::Stopped));
        assert!(
            app_fb.active_device.is_none(),
            "Stopped with Idle phase must clear active_device"
        );

        app_fb.active_device = Some(atv.clone());
        app_fb.engine.set_session_meta_for_test(
            SessionPhase::Error("disconnected".to_string()),
            None,
            CaptureModeChoice::PrimaryMonitor,
        );
        let _ = app_fb.update(Message::Engine(EngineEvent::Stopped));
        assert!(
            app_fb.active_device.is_none(),
            "Stopped with Error phase must clear active_device"
        );
    }
}
