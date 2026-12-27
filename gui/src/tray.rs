// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;

use ksni::menu::{CheckmarkItem, Disposition, StandardItem, SubMenu};
use ksni::{Icon, MenuItem, Status, ToolTip, Tray, TrayMethods};
use throwbeam_core::{sanitize_device_name, CaptureTargetMode, DiscoveredDevice};
use tokio::sync::mpsc;

use crate::i18n::Locale;

/// Returns `true` if `s` looks like an internal Apple hardware model identifier
/// such as `"AppleTV11,1"`, `"AppleTV 14,1"`, `"AudioAccessory5,1"`, or `"Mac14,2"`.
fn is_apple_hardware_model_token(s: &str) -> bool {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let Some((left, right)) = compact.split_once(',') else {
        return false;
    };
    if right.is_empty() || !right.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let alpha_prefix_len = left.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
    let digit_suffix = &left[alpha_prefix_len..];
    alpha_prefix_len >= 2
        && !digit_suffix.is_empty()
        && digit_suffix.bytes().all(|b| b.is_ascii_digit())
}

fn strip_case_insensitive_suffix<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() >= suffix.len() && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
        Some(&s[..s.len() - suffix.len()])
    } else {
        None
    }
}

fn clean_mdns_or_display_label(raw: &str, model_hint: &str) -> String {
    let sanitized = sanitize_device_name(raw);
    let mut s = sanitized.trim().trim_end_matches('.');
    let bare = s.trim_start_matches('.');
    if bare.eq_ignore_ascii_case("_airplay._tcp.local")
        || bare.eq_ignore_ascii_case("_raop._tcp.local")
    {
        return String::new();
    }
    for suffix in ["._airplay._tcp.local", "._raop._tcp.local", ".local"] {
        if let Some(stripped) = strip_case_insensitive_suffix(s, suffix) {
            s = stripped.trim_end_matches('.');
        }
    }
    let mut out = s.trim().to_string();

    // Strip trailing "(<model>)" or internal hardware model tags like "(AppleTV11,1)",
    // while preserving user-facing disambiguation suffixes like "Living Room (2)".
    if let Some(open_idx) = out.rfind('(') {
        if out.ends_with(')') && open_idx < out.len() - 1 {
            let inside = out[open_idx + 1..out.len() - 1].trim();
            let matches_hint = !model_hint.trim().is_empty()
                && !model_hint.trim().eq_ignore_ascii_case("unknown")
                && inside.eq_ignore_ascii_case(model_hint.trim());
            if matches_hint || is_apple_hardware_model_token(inside) {
                out.truncate(open_idx);
                out = out.trim_end().to_string();
            }
        }
    }

    out
}

/// Returns a clean display name for a receiver (e.g., `"Living Room"`),
/// stripping `.local` on hostname fallbacks and omitting internal model identifiers.
pub fn friendly_device_name(dev: &DiscoveredDevice) -> String {
    let cleaned_name = clean_mdns_or_display_label(&dev.name, &dev.model);
    if !cleaned_name.is_empty() {
        return cleaned_name;
    }

    let cleaned_host = clean_mdns_or_display_label(&dev.host_name, &dev.model).replace('-', " ");
    let normalized_host: String = cleaned_host
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if !normalized_host.is_empty() {
        normalized_host
    } else {
        dev.ip.to_string()
    }
}

/// Display / capture mode selectable directly inside each receiver's dropdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureModeChoice {
    PrimaryMonitor,
    Virtual1080p60,
    SingleWindow,
    AudioOnly,
}

impl CaptureModeChoice {
    #[allow(dead_code)]
    pub const VIDEO_MODES: [Self; 3] = [
        Self::PrimaryMonitor,
        Self::Virtual1080p60,
        Self::SingleWindow,
    ];

    pub const ALL: [Self; 4] = [
        Self::PrimaryMonitor,
        Self::Virtual1080p60,
        Self::SingleWindow,
        Self::AudioOnly,
    ];

    pub const fn is_audio_only(self) -> bool {
        matches!(self, Self::AudioOnly)
    }

    pub fn label_for(self, locale: Locale) -> &'static str {
        locale.mode_tray_label(self)
    }

    pub fn active_badge_for(self, locale: Locale) -> &'static str {
        locale.mode_active_badge(self)
    }

    pub fn stop_action_verb_for(self, locale: Locale) -> &'static str {
        locale.mode_stop_verb(self)
    }

    pub fn to_capture_target_mode(self) -> CaptureTargetMode {
        match self {
            Self::PrimaryMonitor | Self::AudioOnly => {
                CaptureTargetMode::PrimaryMonitor { connector: None }
            }
            Self::SingleWindow => CaptureTargetMode::SingleWindow {
                window_id: 0,
                app_id: None,
                title_hint: None,
                isolate_app_audio: false,
            },
            Self::Virtual1080p60 => CaptureTargetMode::VirtualExtendedDisplay {
                name: "ThrowBeam-Virtual-1".to_string(),
                width: 1920,
                height: 1080,
                refresh_hz: 60,
            },
        }
    }
}

/// Explicit wireless display discovery lifecycle state for tray and Control Sheet feedback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryState {
    Scanning,
    Ready,
    Error(String),
}

/// Commands emitted from the `ksni` D-Bus tray thread to the `iced::daemon` event loop.
#[derive(Debug, Clone)]
pub enum TrayCommand {
    CastWithMode {
        device: Box<DiscoveredDevice>,
        mode: CaptureModeChoice,
    },
    RefreshDiscovery,
    StopCasting,
    OpenDirectIp {
        xdg_token: Option<String>,
    },
    OpenInspector {
        xdg_token: Option<String>,
    },
    SetAutostart(bool),
    SetLocale(Locale),
    ForgetReceiver {
        device_id: String,
        endpoint_alias: String,
        device_name: String,
    },
    Quit,
}

/// Pre-rendered `20×20` RGBA PNG glyphs for crisp, single-column aligned `ksni` tray menus.
struct TrayMenuIcons {
    brand_idle: Vec<u8>,
    brand_live: Vec<u8>,
    searching: Vec<u8>,
    tv_idle: Vec<u8>,
    tv_live: Vec<u8>,
    speaker_idle: Vec<u8>,
    speaker_live: Vec<u8>,
    mode_mirror_idle: Vec<u8>,
    mode_mirror_live: Vec<u8>,
    mode_extend_idle: Vec<u8>,
    mode_extend_live: Vec<u8>,
    mode_window_idle: Vec<u8>,
    mode_window_live: Vec<u8>,
    mode_audio_idle: Vec<u8>,
    mode_audio_live: Vec<u8>,
    stop_coral: Vec<u8>,
    ip_cyan: Vec<u8>,
    refresh_cyan: Vec<u8>,
    studio_indigo: Vec<u8>,
    language_slate: Vec<u8>,
    quit_slate: Vec<u8>,
}

impl TrayMenuIcons {
    fn generate() -> Self {
        let idle_c1 = [0xF5, 0xF7, 0xFA]; // Primary silver-white #F5F7FA
        let idle_c2 = [0xD4, 0xDC, 0xEA]; // Soft frosted silver #D4DCEA
        let sub_c1 = [0xE5, 0xEA, 0xF3]; // Secondary light silver #E5EAF3
        let sub_c2 = [0xC2, 0xCC, 0xDC]; // Frosted slate-silver #C2CCDC
        let live_c1 = [0x40, 0x9C, 0xFF]; // Luminous sky blue #409CFF
        let live_c2 = [0x0A, 0x84, 0xFF]; // Accent cobalt blue #0A84FF

        Self {
            brand_idle: render_menu_badge_png(false),
            brand_live: render_menu_badge_png(true),
            searching: render_menu_searching_png(sub_c1, [0x9B, 0xA5, 0xB7]),
            tv_idle: render_menu_tv_png(idle_c1, idle_c2, false),
            tv_live: render_menu_tv_png(live_c1, live_c2, true),
            speaker_idle: render_menu_speaker_png(idle_c1, idle_c2, false),
            speaker_live: render_menu_speaker_png(live_c1, live_c2, true),
            mode_mirror_idle: render_menu_mirror_png(sub_c1, sub_c2, false),
            mode_mirror_live: render_menu_mirror_png(live_c1, live_c2, true),
            mode_extend_idle: render_menu_extend_png(sub_c1, idle_c2, false),
            mode_extend_live: render_menu_extend_png(live_c1, live_c2, true),
            mode_window_idle: render_menu_window_png(sub_c1, sub_c2, false),
            mode_window_live: render_menu_window_png(live_c1, live_c2, true),
            mode_audio_idle: render_menu_audio_png(sub_c1, sub_c2, false),
            mode_audio_live: render_menu_audio_png(live_c1, live_c2, true),
            stop_coral: render_menu_stop_png([0xFF, 0x45, 0x3A], [0xFF, 0x69, 0x61]),
            ip_cyan: render_menu_ip_png(idle_c1, sub_c1),
            refresh_cyan: render_menu_refresh_png(sub_c1, [0x9B, 0xA5, 0xB7]),
            studio_indigo: render_menu_studio_png(idle_c1, idle_c2),
            language_slate: render_menu_language_png(sub_c1, [0x9B, 0xA5, 0xB7]),
            quit_slate: render_menu_quit_png([0x9B, 0xA5, 0xB7]),
        }
    }

    fn mode_icon(&self, mode: CaptureModeChoice, active: bool) -> Vec<u8> {
        match (mode, active) {
            (CaptureModeChoice::PrimaryMonitor, false) => self.mode_mirror_idle.clone(),
            (CaptureModeChoice::PrimaryMonitor, true) => self.mode_mirror_live.clone(),
            (CaptureModeChoice::Virtual1080p60, false) => self.mode_extend_idle.clone(),
            (CaptureModeChoice::Virtual1080p60, true) => self.mode_extend_live.clone(),
            (CaptureModeChoice::SingleWindow, false) => self.mode_window_idle.clone(),
            (CaptureModeChoice::SingleWindow, true) => self.mode_window_live.clone(),
            (CaptureModeChoice::AudioOnly, false) => self.mode_audio_idle.clone(),
            (CaptureModeChoice::AudioOnly, true) => self.mode_audio_live.clone(),
        }
    }
}

/// Live tray menu state mirrored into `ksni::Handle<ThrowBeamTray>`.
pub struct ThrowBeamTray {
    pub locale: Locale,
    pub discovered_devices: Vec<DiscoveredDevice>,
    pub discovery_state: DiscoveryState,
    pub active_device_id: Option<String>,
    pub active_target_name: Option<String>,
    pub active_mode: CaptureModeChoice,
    pub is_casting: bool,
    pub status_line: String,
    pub autostart_enabled: bool,
    pub autostart_busy: bool,
    pub paired_device_keys: HashSet<String>,
    pub cmd_tx: mpsc::UnboundedSender<TrayCommand>,
    idle_icons: Arc<Vec<Icon>>,
    active_icons: Arc<Vec<Icon>>,
    menu_icons: Arc<TrayMenuIcons>,
}

impl ThrowBeamTray {
    pub fn new(cmd_tx: mpsc::UnboundedSender<TrayCommand>, locale: Locale) -> Self {
        Self {
            locale,
            discovered_devices: Vec::new(),
            discovery_state: DiscoveryState::Scanning,
            active_device_id: None,
            active_target_name: None,
            active_mode: CaptureModeChoice::PrimaryMonitor,
            is_casting: false,
            status_line: locale.tray_status_ready().to_string(),
            autostart_enabled: false,
            autostart_busy: false,
            paired_device_keys: HashSet::new(),
            cmd_tx,
            idle_icons: Arc::new(vec![
                render_tray_icon_sized(48, false),
                render_tray_icon_sized(32, false),
                render_tray_icon_sized(24, false),
                render_tray_icon_sized(22, false),
                render_tray_icon_sized(16, false),
            ]),
            active_icons: Arc::new(vec![
                render_tray_icon_sized(48, true),
                render_tray_icon_sized(32, true),
                render_tray_icon_sized(24, true),
                render_tray_icon_sized(22, true),
                render_tray_icon_sized(16, true),
            ]),
            menu_icons: Arc::new(TrayMenuIcons::generate()),
        }
    }
    pub fn is_device_paired(&self, dev: &DiscoveredDevice) -> bool {
        if self.paired_device_keys.is_empty() {
            return false;
        }
        let id_upper = dev.id.trim().to_ascii_uppercase();
        let endpoint_upper = format!("{}:{}", dev.ip, dev.port).to_ascii_uppercase();
        self.paired_device_keys.contains(&id_upper)
            || self.paired_device_keys.contains(&endpoint_upper)
    }
}

impl Tray for ThrowBeamTray {
    fn id(&self) -> String {
        "com.throwbeam.ThrowBeam".to_string()
    }

    fn title(&self) -> String {
        if let Some(ref target) = self.active_target_name {
            format!(
                "ThrowBeam — {target} ({})",
                self.active_mode.active_badge_for(self.locale)
            )
        } else {
            "ThrowBeam".to_string()
        }
    }

    fn status(&self) -> Status {
        Status::Active
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        if self.is_casting {
            (*self.active_icons).clone()
        } else {
            (*self.idle_icons).clone()
        }
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: self.title(),
            description: self.status_line.clone(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let xdg_token = ksni::current_xdg_activation_token();
        let _ = self.cmd_tx.send(TrayCommand::OpenInspector { xdg_token });
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();

        // 1. Top Brand / Live Status Header
        items.push(
            StandardItem {
                label: self.status_line.clone(),
                enabled: false,
                icon_data: if self.is_casting {
                    self.menu_icons.brand_live.clone()
                } else {
                    self.menu_icons.brand_idle.clone()
                },
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);

        // 2. Discovered Wireless Receivers — clean display names + per-receiver mode dropdown
        if self.discovered_devices.is_empty() {
            let empty_label = match &self.discovery_state {
                DiscoveryState::Scanning => self.locale.searching_for_receivers(),
                DiscoveryState::Ready => self.locale.no_receivers_found(),
                DiscoveryState::Error(_) => self.locale.tray_discovery_unavailable(),
            };
            items.push(
                StandardItem {
                    label: empty_label.to_string(),
                    enabled: false,
                    icon_data: self.menu_icons.searching.clone(),
                    ..Default::default()
                }
                .into(),
            );
        } else {
            for dev in &self.discovered_devices {
                let name = friendly_device_name(dev);
                let is_audio_only_dev = dev.is_audio_only();
                let is_connected_here =
                    self.is_casting && self.active_device_id.as_deref() == Some(dev.id.as_str());

                let parent_label = if is_connected_here {
                    format!(
                        "{name}   ·   {}",
                        self.active_mode.active_badge_for(self.locale)
                    )
                } else {
                    name.clone()
                };

                let available_modes: &[CaptureModeChoice] = if is_audio_only_dev {
                    &[CaptureModeChoice::AudioOnly]
                } else {
                    &CaptureModeChoice::ALL
                };

                let is_paired = self.is_device_paired(dev);
                let mut sub_items: Vec<MenuItem<Self>> =
                    Vec::with_capacity(available_modes.len() + 3);
                for &mode in available_modes {
                    let is_this_mode_active = is_connected_here && self.active_mode == mode;
                    let item_label = match (mode, is_this_mode_active) {
                        (CaptureModeChoice::SingleWindow, true) => {
                            format!("{}   ✓", self.locale.tray_change_shared_window())
                        }
                        (_, true) => format!("{}   ✓", mode.label_for(self.locale)),
                        (_, false) => mode.label_for(self.locale).to_string(),
                    };
                    let dev_clone = dev.clone();
                    sub_items.push(
                        StandardItem {
                            label: item_label,
                            icon_data: self.menu_icons.mode_icon(mode, is_this_mode_active),
                            activate: Box::new(move |tray: &mut Self| {
                                let _ = tray.cmd_tx.send(TrayCommand::CastWithMode {
                                    device: Box::new(dev_clone.clone()),
                                    mode,
                                });
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }

                if is_connected_here || is_paired {
                    sub_items.push(MenuItem::Separator);
                }

                if is_connected_here {
                    sub_items.push(
                        StandardItem {
                            label: self.locale.tray_disconnect().to_string(),
                            icon_data: self.menu_icons.stop_coral.clone(),
                            disposition: Disposition::Warning,
                            activate: Box::new(|tray: &mut Self| {
                                let _ = tray.cmd_tx.send(TrayCommand::StopCasting);
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }

                if is_paired {
                    let forget_id = dev.id.clone();
                    let forget_alias = format!("{}:{}", dev.ip, dev.port);
                    let forget_name = name.clone();
                    sub_items.push(
                        StandardItem {
                            label: self.locale.forget_receiver().to_string(),
                            icon_data: self.menu_icons.stop_coral.clone(),
                            disposition: Disposition::Warning,
                            activate: Box::new(move |tray: &mut Self| {
                                let _ = tray.cmd_tx.send(TrayCommand::ForgetReceiver {
                                    device_id: forget_id.clone(),
                                    endpoint_alias: forget_alias.clone(),
                                    device_name: forget_name.clone(),
                                });
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }

                items.push(
                    SubMenu {
                        label: parent_label,
                        icon_data: match (is_audio_only_dev, is_connected_here) {
                            (true, true) => self.menu_icons.speaker_live.clone(),
                            (true, false) => self.menu_icons.speaker_idle.clone(),
                            (false, true) => self.menu_icons.tv_live.clone(),
                            (false, false) => self.menu_icons.tv_idle.clone(),
                        },
                        submenu: sub_items,
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        // 3. Quick 1-click top-level Stop item ONLY when actively streaming (zero idle clutter)
        if self.is_casting {
            let verb = self.active_mode.stop_action_verb_for(self.locale);
            let stop_label = match &self.active_target_name {
                Some(t) if !t.trim().is_empty() && t != "None" => format!("{verb} ({t})"),
                _ => verb.to_string(),
            };
            items.push(
                StandardItem {
                    label: stop_label,
                    icon_data: self.menu_icons.stop_coral.clone(),
                    disposition: Disposition::Warning,
                    activate: Box::new(|tray: &mut Self| {
                        let _ = tray.cmd_tx.send(TrayCommand::StopCasting);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        // 4. Network & ThrowBeam Sheet Controls
        items.push(
            StandardItem {
                label: self.locale.connect_by_ip().to_string(),
                icon_data: self.menu_icons.ip_cyan.clone(),
                activate: Box::new(|tray: &mut Self| {
                    let xdg_token = ksni::current_xdg_activation_token();
                    let _ = tray.cmd_tx.send(TrayCommand::OpenDirectIp { xdg_token });
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: self.locale.tray_refresh_receivers().to_string(),
                enabled: !matches!(self.discovery_state, DiscoveryState::Scanning),
                icon_data: self.menu_icons.refresh_cyan.clone(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.cmd_tx.send(TrayCommand::RefreshDiscovery);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: self.locale.tray_controls().to_string(),
                icon_data: self.menu_icons.studio_indigo.clone(),
                activate: Box::new(|tray: &mut Self| {
                    let xdg_token = ksni::current_xdg_activation_token();
                    let _ = tray.cmd_tx.send(TrayCommand::OpenInspector { xdg_token });
                }),
                ..Default::default()
            }
            .into(),
        );

        // 5. Login Autostart Checkmark Toggle (non-blocking XDG / Flatpak Background portal)
        items.push(
            CheckmarkItem {
                label: self.locale.start_at_login().to_string(),
                checked: self.autostart_enabled,
                enabled: !self.autostart_busy,
                activate: Box::new(|tray: &mut Self| {
                    if !tray.autostart_busy {
                        let target = !tray.autostart_enabled;
                        let _ = tray.cmd_tx.send(TrayCommand::SetAutostart(target));
                    }
                }),
                ..Default::default()
            }
            .into(),
        );

        // 6. Compact Language Submenu (live switcher for both tray & Control Sheet)
        let lang_items: Vec<MenuItem<Self>> = Locale::all()
            .iter()
            .copied()
            .map(|loc| {
                let label = if loc == self.locale {
                    format!("{}   ✓", loc.native_name())
                } else {
                    loc.native_name().to_string()
                };
                StandardItem {
                    label,
                    activate: Box::new(move |tray: &mut Self| {
                        let _ = tray.cmd_tx.send(TrayCommand::SetLocale(loc));
                    }),
                    ..Default::default()
                }
                .into()
            })
            .collect();
        items.push(
            SubMenu {
                label: self.locale.tray_language().to_string(),
                icon_data: self.menu_icons.language_slate.clone(),
                submenu: lang_items,
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        items.push(
            StandardItem {
                label: self.locale.tray_quit().to_string(),
                icon_data: self.menu_icons.quit_slate.clone(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.cmd_tx.send(TrayCommand::Quit);
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

/// Returns `true` when sandbox markers indicate that requesting a well-known D-Bus name
/// (`org.kde.StatusNotifierItem-<pid>-<id>`) will be denied by a D-Bus filter proxy
/// (such as Flatpak's `xdg-dbus-proxy` or Snap confinement).
fn detect_sandboxed_dbus_env(
    flatpak_info_exists: bool,
    flatpak_id: Option<&OsStr>,
    snap: Option<&OsStr>,
    snap_name: Option<&OsStr>,
) -> bool {
    let non_empty = |value: Option<&OsStr>| {
        value.is_some_and(|v| !v.is_empty() && v.to_str().is_none_or(|s| !s.trim().is_empty()))
    };
    flatpak_info_exists || non_empty(flatpak_id) || non_empty(snap) || non_empty(snap_name)
}

/// Checks whether the current process is running inside a Flatpak or Snap sandbox where
/// `ksni` must register using its unique D-Bus bus name (`disable_dbus_name(true)`).
fn is_sandboxed_dbus_env() -> bool {
    detect_sandboxed_dbus_env(
        Path::new("/.flatpak-info").exists(),
        std::env::var_os("FLATPAK_ID").as_deref(),
        std::env::var_os("SNAP").as_deref(),
        std::env::var_os("SNAP_NAME").as_deref(),
    )
}

/// Spawns the `ksni` StatusNotifierItem service on the current Tokio runtime.
///
/// Inside Flatpak/Snap sandboxes, `xdg-dbus-proxy` blocks `RequestName` for well-known
/// `org.kde.StatusNotifierItem-<pid>-<id>` names when only
/// `--talk-name=org.kde.StatusNotifierWatcher` is granted, so we register directly via the
/// unique D-Bus bus name (`disable_dbus_name(true)`). On unsandboxed hosts, we first request
/// the spec-compliant well-known name and automatically fall back to `disable_dbus_name(true)`
/// if a restricted D-Bus policy rejects well-known name ownership.
pub async fn spawn_tray_service(
    cmd_tx: mpsc::UnboundedSender<TrayCommand>,
    locale: Locale,
    autostart_enabled: bool,
) -> Result<ksni::Handle<ThrowBeamTray>, ksni::Error> {
    let make_tray = |tx| {
        let mut tray = ThrowBeamTray::new(tx, locale);
        tray.autostart_enabled = autostart_enabled;
        tray
    };
    if is_sandboxed_dbus_env() {
        return make_tray(cmd_tx).disable_dbus_name(true).spawn().await;
    }

    match make_tray(cmd_tx.clone()).spawn().await {
        Ok(handle) => Ok(handle),
        Err(_) => make_tray(cmd_tx).disable_dbus_name(true).spawn().await,
    }
}

// ============================================================================
// Anti-Aliased SDF Vector Icon Renderer (HiDPI ARGB32 + 20x20 Menu RGBA PNG)
// ============================================================================

const MENU_ICON_SIZE: usize = 20;

#[inline]
fn smooth_alpha(sd: f32, feather: f32) -> f32 {
    ((0.5 - sd / feather).clamp(0.0, 1.0)).powf(0.90)
}

#[inline]
fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, hw: f32, hh: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (hw - r);
    let qy = (py - cy).abs() - (hh - r);
    let out = qx.max(0.0).hypot(qy.max(0.0)) - r;
    let ins = qx.max(qy).min(0.0);
    out + ins
}

#[inline]
fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = (bax * bax + bay * bay).max(1e-6);
    let h = ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0);
    (pax - bax * h).hypot(pay - bay * h)
}

/// Exact SDF to a circular arc with semicircular capsule end-caps.
#[inline]
fn sd_arc_directed(
    p: (f32, f32),
    center: (f32, f32),
    dir_angle_rad: f32,
    half_angle_rad: f32,
    radius: f32,
    thickness: f32,
) -> f32 {
    let dx = p.0 - center.0;
    let dy = p.1 - center.1;
    let (sa, ca) = dir_angle_rad.sin_cos();
    let qy = dx * ca + dy * sa;
    let qx = (-dx * sa + dy * ca).abs();
    let (sc_sin, sc_cos) = half_angle_rad.sin_cos();
    let dist = if sc_cos * qx > sc_sin * qy {
        (qx - radius * sc_sin).hypot(qy - radius * sc_cos)
    } else {
        (qx.hypot(qy) - radius).abs()
    };
    dist - thickness
}

#[inline]
fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    let t = t.clamp(0.0, 1.0);
    (a as f32 + (b as f32 - a as f32) * t).round() as u8
}

#[inline]
fn lerp_rgb(c1: [u8; 3], c2: [u8; 3], t: f32) -> [u8; 3] {
    [
        lerp_u8(c1[0], c2[0], t),
        lerp_u8(c1[1], c2[1], t),
        lerp_u8(c1[2], c2[2], t),
    ]
}

#[inline]
fn blend_over_rgba(dst: &mut [u8; 4], src_rgb: [u8; 3], src_a: f32) {
    let sa = src_a.clamp(0.0, 1.0);
    if sa <= 0.001 {
        return;
    }
    let da = dst[3] as f32 / 255.0;
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 0.001 {
        return;
    }
    for c in 0..3 {
        let sc = src_rgb[c] as f32 / 255.0;
        let dc = dst[c] as f32 / 255.0;
        let out_c = (sc * sa + dc * da * (1.0 - sa)) / out_a;
        dst[c] = (out_c * 255.0).round().clamp(0.0, 255.0) as u8;
    }
    dst[3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}

/// Exact unsigned distance from `(px, py)` to a 90-degree circular arc centered at
/// `(cx, cy)` with radius `r` spanning the quadrant given by signs `(sx, sy)` in `{-1.0, +1.0}`.
#[inline]
fn dist_quarter_arc(px: f32, py: f32, cx: f32, cy: f32, r: f32, sx: f32, sy: f32) -> f32 {
    let dx = (px - cx) * sx;
    let dy = (py - cy) * sy;
    if dx >= 0.0 && dy >= 0.0 {
        (dx.hypot(dy) - r).abs()
    } else {
        (dx - r).hypot(dy).min(dx.hypot(dy - r))
    }
}

/// Exact unsigned distance to the centerline of the official ThrowBeam open display bezel
/// (`assets/com.throwbeam.ThrowBeam.svg`, `viewBox 0 0 128 128`).
#[inline]
fn dist_throwbeam_open_bezel(x: f32, y: f32) -> f32 {
    let d_left = sd_segment(x, y, 29.5, 65.5, 29.5, 41.5);
    let d_tl = dist_quarter_arc(x, y, 41.0, 41.5, 11.5, -1.0, -1.0);
    let d_top = sd_segment(x, y, 41.0, 30.0, 91.0, 30.0);
    let d_tr = dist_quarter_arc(x, y, 91.0, 41.5, 11.5, 1.0, -1.0);
    let d_right = sd_segment(x, y, 102.5, 41.5, 102.5, 74.0);
    let d_br = dist_quarter_arc(x, y, 91.0, 74.0, 11.5, 1.0, 1.0);
    let d_bot = sd_segment(x, y, 91.0, 85.5, 76.5, 85.5);
    d_left
        .min(d_tl)
        .min(d_top)
        .min(d_tr)
        .min(d_right)
        .min(d_br)
        .min(d_bot)
}

/// Exact signed distance to the official ThrowBeam two-facet diagonal beam wedge
/// (`assets/com.throwbeam.ThrowBeam.svg`, `viewBox 0 0 128 128`).
#[inline]
fn sd_throwbeam_beam(x: f32, y: f32) -> f32 {
    // Bottom edge: (87.11, 67.65) -> (43.73, 87.32)
    const BOT_TX: f32 = -0.910_76;
    const BOT_TY: f32 = 0.412_97;
    const BOT_NX: f32 = 0.412_97;
    const BOT_NY: f32 = 0.910_76;

    // Left edge: (38.11, 81.91) -> (52.99, 45.45)
    const LEFT_TX: f32 = 0.377_86;
    const LEFT_TY: f32 = -0.925_86;
    const LEFT_NX: f32 = -0.925_86;
    const LEFT_NY: f32 = -0.377_86;

    // Pairwise-disjoint rounded corner Voronoi wedges matching the SVG arcs/quadratics
    if x > 85.25 && y < 47.25 {
        return (x - 85.25).hypot(y - 47.25) - 5.50;
    }
    if x < 58.50 && (x - 58.50) * LEFT_TX + (y - 47.70) * LEFT_TY > 0.0 {
        return (x - 58.50).hypot(y - 47.70) - 5.95;
    }
    if y > 62.00 && (x - 84.55) * (-BOT_TX) + (y - 62.00) * (-BOT_TY) > 0.0 {
        return (x - 84.55).hypot(y - 62.00) - 6.20;
    }
    if (x - 42.00) * (-LEFT_TX) + (y - 83.50) * (-LEFT_TY) > 0.0
        && (x - 42.00) * BOT_TX + (y - 83.50) * BOT_TY > 0.0
    {
        return (x - 42.00).hypot(y - 83.50) - 4.20;
    }

    let h_top = 41.75 - y;
    let h_right = x - 90.75;
    let h_bot = (x - 87.11) * BOT_NX + (y - 67.65) * BOT_NY;
    let h_left = (x - 38.11) * LEFT_NX + (y - 81.91) * LEFT_NY;
    h_top.max(h_right).max(h_bot).max(h_left)
}

/// Signed distance to the diagonal crease `(38.80, 86.22) -> (89.14, 43.36)` splitting
/// the upper-left (`< 0`) and lower-right (`> 0`) ThrowBeam beam facets.
#[inline]
fn beam_crease_sd(x: f32, y: f32) -> f32 {
    (x - 38.80) * 0.648_27 + (y - 86.22) * 0.761_41
}

#[inline]
fn linear_grad_t(x: f32, y: f32, x0: f32, y0: f32, x1: f32, y1: f32) -> f32 {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let denom = (dx * dx + dy * dy).max(1e-6);
    (((x - x0) * dx + (y - y0) * dy) / denom).clamp(0.0, 1.0)
}

#[inline]
fn over_premul(dst: &mut [f32; 4], rgb: [u8; 3], alpha: f32) {
    let a = alpha.clamp(0.0, 1.0);
    if a <= 1e-4 {
        return;
    }
    let inv = 1.0 - a;
    dst[0] = (rgb[0] as f32 / 255.0) * a + dst[0] * inv;
    dst[1] = (rgb[1] as f32 / 255.0) * a + dst[1] * inv;
    dst[2] = (rgb[2] as f32 / 255.0) * a + dst[2] * inv;
    dst[3] = a + dst[3] * inv;
}

#[inline]
fn premul_avg_to_rgba(acc: [f32; 4], inv_samples: f32) -> [u8; 4] {
    let a = (acc[3] * inv_samples).clamp(0.0, 1.0);
    if a <= 1.0 / 512.0 {
        return [0, 0, 0, 0];
    }
    let r = ((acc[0] * inv_samples) / a).clamp(0.0, 1.0);
    let g = ((acc[1] * inv_samples) / a).clamp(0.0, 1.0);
    let b = ((acc[2] * inv_samples) / a).clamp(0.0, 1.0);
    [
        (r * 255.0).round() as u8,
        (g * 255.0).round() as u8,
        (b * 255.0).round() as u8,
        (a * 255.0).round() as u8,
    ]
}

/// Renders the ThrowBeam open-display-frame + diagonal-beam tray icon at `24×24` in
/// **big-endian ARGB32** (`[A, R, G, B]`) network byte order.
#[cfg(test)]
pub fn render_tray_icon_argb32(active: bool) -> Icon {
    render_tray_icon_sized(24, active)
}

/// Renders a crisp 4×4 supersampled ThrowBeam app squircle icon in sRGB RGBA (`[R, G, B, A]`)
/// for Wayland `xdg-toplevel-icon-v1` / Alt-Tab window chrome.
///
/// Matches `assets/com.throwbeam.ThrowBeam.svg` (`viewBox 0 0 128 128`) and the Control Sheet
/// header squircle: dark navy gradient squircle (`#1A2D50` → `#0E1A30`), cyan origin dot
/// (`#38BDF8`), two-facet diagonal cyan beam (`#0A84FF→#1E9EFF` / `#2BB5FF→#5EE2FF`), and
/// crisp white open display bezel (`#FFFFFF`).
pub fn render_throwbeam_window_icon_rgba(size: usize) -> Vec<u8> {
    const SS: usize = 4;
    const INV_SAMPLES: f32 = 1.0 / (SS * SS) as f32;
    let mut rgba_buf = vec![0u8; size * size * 4];
    if size == 0 {
        return rgba_buf;
    }

    let svg_per_px = 128.0 / size as f32;
    let aa = (svg_per_px / SS as f32).max(1e-3);

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0_f32; 4];
            for sy in 0..SS {
                let uy = (y as f32 + (sy as f32 + 0.5) / SS as f32) * svg_per_px;
                for sx in 0..SS {
                    let ux = (x as f32 + (sx as f32 + 0.5) / SS as f32) * svg_per_px;
                    let mut sample = [0.0_f32; 4];

                    // 1. Dark navy gradient rounded squircle (`x=6..122, rx=28`) + subtle rim
                    let sd_sq = sd_rounded_box(ux, uy, 64.0, 64.0, 58.0, 58.0, 28.0);
                    let sq_cov = (0.5 - sd_sq / aa).clamp(0.0, 1.0);
                    if sq_cov > 1e-4 {
                        let t_bg = linear_grad_t(ux, uy, 16.0, 8.0, 114.0, 120.0);
                        let bg_rgb = lerp_rgb([0x1A, 0x2D, 0x50], [0x0E, 0x1A, 0x30], t_bg);
                        over_premul(&mut sample, bg_rgb, sq_cov);

                        let rim_cov = sq_cov * (0.5 + (sd_sq + 2.2) / aa).clamp(0.0, 1.0);
                        if rim_cov > 1e-4 {
                            over_premul(&mut sample, [0x2B, 0x4C, 0x82], rim_cov);
                        }
                    }

                    // 2. Cyan origin dot (`cx=27.91, cy=95.49, r=7.5`, `#38BDF8`)
                    let sd_dot = (ux - 27.91).hypot(uy - 95.49) - 7.5;
                    let dot_cov = (0.5 - sd_dot / aa).clamp(0.0, 1.0);
                    if dot_cov > 1e-4 {
                        over_premul(&mut sample, [0x38, 0xBD, 0xF8], dot_cov);
                    }

                    // 3. Two-facet diagonal cyan beam
                    let sd_b = sd_throwbeam_beam(ux, uy);
                    let beam_cov = (0.5 - sd_b / aa).clamp(0.0, 1.0);
                    if beam_cov > 1e-4 {
                        let t_upper = linear_grad_t(ux, uy, 36.0, 88.0, 92.0, 40.0);
                        let c_upper = lerp_rgb([0x2B, 0xB5, 0xFF], [0x5E, 0xE2, 0xFF], t_upper);
                        let t_lower = linear_grad_t(ux, uy, 36.0, 88.0, 92.0, 42.0);
                        let c_lower = lerp_rgb([0x0A, 0x84, 0xFF], [0x1E, 0x9E, 0xFF], t_lower);
                        let lower_mix = (0.5 + beam_crease_sd(ux, uy) / aa).clamp(0.0, 1.0);
                        let beam_rgb = lerp_rgb(c_upper, c_lower, lower_mix);
                        over_premul(&mut sample, beam_rgb, beam_cov);
                    }

                    // 4. Crisp white open display bezel (`stroke-width="10.5"`, round caps/joins)
                    let sd_bezel = dist_throwbeam_open_bezel(ux, uy) - 5.25;
                    let bezel_cov = (0.5 - sd_bezel / aa).clamp(0.0, 1.0);
                    if bezel_cov > 1e-4 {
                        over_premul(&mut sample, [0xFF, 0xFF, 0xFF], bezel_cov);
                    }

                    acc[0] += sample[0];
                    acc[1] += sample[1];
                    acc[2] += sample[2];
                    acc[3] += sample[3];
                }
            }

            let out = premul_avg_to_rgba(acc, INV_SAMPLES);
            let i = (y * size + x) * 4;
            rgba_buf[i..i + 4].copy_from_slice(&out);
        }
    }
    rgba_buf
}

/// Tightly framed SVG-to-pixel projection parameters for [`render_tray_icon_sized`],
/// accounting for the optical stroke and dot radii so the glyph fills 96% edge-to-edge
/// without clipping any outer edge pixels.
#[derive(Debug, Clone, Copy)]
struct TrayIconLayout {
    glyph_cx: f32,
    glyph_cy: f32,
    svg_per_px: f32,
    half_stroke: f32,
    dot_r: f32,
}

fn tray_icon_layout(size: usize) -> TrayIconLayout {
    const DOT_CX: f32 = 27.91;
    const DOT_CY: f32 = 95.49;
    const BEZEL_LEFT: f32 = 29.5;
    const BEZEL_RIGHT: f32 = 102.5;
    const BEZEL_TOP: f32 = 30.0;
    const BEZEL_BOTTOM: f32 = 85.5;

    let s = (size.max(1)) as f32;
    let usable = s * 0.96;

    // Converge optical stroke/dot floors together with the glyph's true outer bounding box
    // so small top-bar icons (16–24px) maximize fill cleanly without clipping outer pixels.
    let mut half_stroke = 6.0_f32;
    let mut dot_r = 8.4_f32;
    let mut min_x = (DOT_CX - dot_r).min(BEZEL_LEFT - half_stroke);
    let mut max_x = BEZEL_RIGHT + half_stroke;
    let mut min_y = BEZEL_TOP - half_stroke;
    let mut max_y = (DOT_CY + dot_r).max(BEZEL_BOTTOM + half_stroke);
    let mut svg_per_px = (max_x - min_x).max(max_y - min_y) / usable;

    for _ in 0..12 {
        let next_half_stroke = 6.0_f32.max(1.12 * svg_per_px);
        let next_dot_r = 8.4_f32.max(1.42 * svg_per_px);
        let converged =
            (next_half_stroke - half_stroke).abs() < 1e-4 && (next_dot_r - dot_r).abs() < 1e-4;
        half_stroke = next_half_stroke;
        dot_r = next_dot_r;
        min_x = (DOT_CX - dot_r).min(BEZEL_LEFT - half_stroke);
        max_x = BEZEL_RIGHT + half_stroke;
        min_y = BEZEL_TOP - half_stroke;
        max_y = (DOT_CY + dot_r).max(BEZEL_BOTTOM + half_stroke);
        svg_per_px = (max_x - min_x).max(max_y - min_y) / usable;
        if converged {
            break;
        }
    }

    TrayIconLayout {
        glyph_cx: 0.5 * (min_x + max_x),
        glyph_cy: 0.5 * (min_y + max_y),
        svg_per_px,
        half_stroke,
        dot_r,
    }
}

/// Renders a crisp 4×4 supersampled ThrowBeam open-display-frame + diagonal-beam + origin-dot
/// silhouette at arbitrary resolution (`16`, `20`, `22`, `24`, `32`, `48`) in **big-endian ARGB32
/// (`[A, R, G, B]`)** network byte order for HiDPI Wayland top bars and `ksni` brand menu glyphs:
/// - Idle: Pure bright crisp `#FFFFFF` open display bezel & origin dot + bright `#FFFFFF` /
///   `#DCE6F4` two-facet diagonal beam matching native white GNOME/KDE top-bar icons
/// - Active: Pure bright crisp `#FFFFFF` open display bezel (21:1 dark-panel contrast) +
///   luminous electric sky-cyan two-facet beam (`#4CC9FF -> #82F0FF` / `#18A4FF -> #38C6FF`) +
///   glowing bright cyan origin dot (`#68E8FF`), matching `assets/com.throwbeam.ThrowBeam.svg`
pub fn render_tray_icon_sized(size: usize, active: bool) -> Icon {
    const SS: usize = 4;
    const INV_SAMPLES: f32 = 1.0 / (SS * SS) as f32;

    let mut data = vec![0u8; size * size * 4];
    if size == 0 {
        return Icon {
            width: 0,
            height: 0,
            data,
        };
    }

    let s = size as f32;
    let layout = tray_icon_layout(size);
    let svg_per_px = layout.svg_per_px;
    let aa = (svg_per_px / SS as f32).max(1e-3);
    let half_stroke = layout.half_stroke;
    let dot_r = layout.dot_r;

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0_f32; 4];
            for sy in 0..SS {
                let py = y as f32 + (sy as f32 + 0.5) / SS as f32;
                let gy = layout.glyph_cy + (py - s * 0.5) * svg_per_px;
                for sx in 0..SS {
                    let px = x as f32 + (sx as f32 + 0.5) / SS as f32;
                    let gx = layout.glyph_cx + (px - s * 0.5) * svg_per_px;
                    let mut sample = [0.0_f32; 4];

                    // 1. Origin dot
                    let sd_dot = (gx - 27.91).hypot(gy - 95.49) - dot_r;
                    let dot_cov = (0.5 - sd_dot / aa).clamp(0.0, 1.0);
                    if dot_cov > 1e-4 {
                        let dot_rgb = if active {
                            [0x68, 0xE8, 0xFF]
                        } else {
                            [0xFF, 0xFF, 0xFF]
                        };
                        over_premul(&mut sample, dot_rgb, dot_cov);
                    }

                    // 2. Two-facet diagonal ThrowBeam wedge
                    let sd_b = sd_throwbeam_beam(gx, gy);
                    let beam_cov = (0.5 - sd_b / aa).clamp(0.0, 1.0);
                    if beam_cov > 1e-4 {
                        let t_upper = linear_grad_t(gx, gy, 36.0, 88.0, 92.0, 40.0);
                        let t_lower = linear_grad_t(gx, gy, 36.0, 88.0, 92.0, 42.0);
                        let (c_upper, c_lower) = if active {
                            (
                                lerp_rgb([0x4C, 0xC9, 0xFF], [0x82, 0xF0, 0xFF], t_upper),
                                lerp_rgb([0x18, 0xA4, 0xFF], [0x38, 0xC6, 0xFF], t_lower),
                            )
                        } else {
                            ([0xFF, 0xFF, 0xFF], [0xDC, 0xE6, 0xF4])
                        };
                        let lower_mix = (0.5 + beam_crease_sd(gx, gy) / aa).clamp(0.0, 1.0);
                        let beam_rgb = lerp_rgb(c_upper, c_lower, lower_mix);
                        over_premul(&mut sample, beam_rgb, beam_cov);
                    }

                    // 3. Crisp pure-white open rounded display frame (maximum top-bar contrast)
                    let sd_bezel = dist_throwbeam_open_bezel(gx, gy) - half_stroke;
                    let bezel_cov = (0.5 - sd_bezel / aa).clamp(0.0, 1.0);
                    if bezel_cov > 1e-4 {
                        over_premul(&mut sample, [0xFF, 0xFF, 0xFF], bezel_cov);
                    }

                    acc[0] += sample[0];
                    acc[1] += sample[1];
                    acc[2] += sample[2];
                    acc[3] += sample[3];
                }
            }

            let rgba = premul_avg_to_rgba(acc, INV_SAMPLES);
            // Strictly big-endian ARGB32 ([A, R, G, B]) network byte order
            let idx = (y * size + x) * 4;
            data[idx] = rgba[3];
            data[idx + 1] = rgba[0];
            data[idx + 2] = rgba[1];
            data[idx + 3] = rgba[2];
        }
    }

    Icon {
        width: size as i32,
        height: size as i32,
        data,
    }
}

fn render_menu_canvas(mut pixel_fn: impl FnMut(f32, f32) -> [u8; 4]) -> Vec<u8> {
    let mut rgba = vec![0u8; MENU_ICON_SIZE * MENU_ICON_SIZE * 4];
    for y in 0..MENU_ICON_SIZE {
        for x in 0..MENU_ICON_SIZE {
            let out = pixel_fn(x as f32 + 0.5, y as f32 + 0.5);
            let i = (y * MENU_ICON_SIZE + x) * 4;
            rgba[i..i + 4].copy_from_slice(&out);
        }
    }
    encode_rgba_png(MENU_ICON_SIZE as u32, MENU_ICON_SIZE as u32, &rgba)
}

fn render_menu_badge_png(active: bool) -> Vec<u8> {
    let icon = render_tray_icon_sized(MENU_ICON_SIZE, active);
    let mut rgba = vec![0u8; MENU_ICON_SIZE * MENU_ICON_SIZE * 4];
    for (i, px) in icon.data.as_chunks::<4>().0.iter().enumerate() {
        rgba[i * 4] = px[1];
        rgba[i * 4 + 1] = px[2];
        rgba[i * 4 + 2] = px[3];
        rgba[i * 4 + 3] = px[0];
    }
    encode_rgba_png(MENU_ICON_SIZE as u32, MENU_ICON_SIZE as u32, &rgba)
}

fn render_menu_searching_png(c1: [u8; 3], c2: [u8; 3]) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, ((px + py) / (2.0 * n)).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let dot_d = (px - 10.0).hypot(py - 13.5) - 1.55;
        let w1 = sd_arc_directed(
            (px, py),
            (10.0, 13.5),
            -std::f32::consts::FRAC_PI_2,
            0.85,
            4.6,
            0.85,
        );
        let w2 = sd_arc_directed(
            (px, py),
            (10.0, 13.5),
            -std::f32::consts::FRAC_PI_2,
            0.78,
            8.2,
            0.85,
        );
        blend_over_rgba(&mut out, col, smooth_alpha(dot_d.min(w1.min(w2)), 1.02));
        out
    })
}

fn render_menu_tv_png(c1: [u8; 3], c2: [u8; 3], active: bool) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, (px / n).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let sd_screen = sd_rounded_box(px, py, 10.0, 8.3, 7.8, 5.2, 2.1);
        if active {
            blend_over_rgba(&mut out, col, smooth_alpha(sd_screen + 0.6, 1.0) * 0.28);
            let dot_d = (px - 14.5).hypot(py - 6.0) - 1.45;
            blend_over_rgba(&mut out, [0x78, 0xC2, 0xFF], smooth_alpha(dot_d, 1.0));
        }
        blend_over_rgba(&mut out, col, smooth_alpha(sd_screen.abs() - 0.95, 1.05));
        let stand_d = sd_segment(px, py, 6.5, 16.3, 13.5, 16.3) - 0.92;
        let neck_d = sd_segment(px, py, 10.0, 13.6, 10.0, 16.1) - 0.85;
        blend_over_rgba(&mut out, col, smooth_alpha(stand_d.min(neck_d), 1.0));
        out
    })
}

fn render_menu_speaker_png(c1: [u8; 3], c2: [u8; 3], active: bool) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, (py / n).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let sd_body = sd_rounded_box(px, py, 10.0, 10.0, 5.2, 7.6, 2.2);
        if active {
            blend_over_rgba(&mut out, col, smooth_alpha(sd_body + 0.6, 1.0) * 0.28);
        }
        blend_over_rgba(&mut out, col, smooth_alpha(sd_body.abs() - 0.92, 1.05));
        // Tweeter dot
        let tweeter_d = (px - 10.0).hypot(py - 6.2) - 1.25;
        let tweeter_col = if active { [0x78, 0xC2, 0xFF] } else { col };
        blend_over_rgba(&mut out, tweeter_col, smooth_alpha(tweeter_d, 1.0));
        // Woofer ring + center dust cap
        let woofer_dist = (px - 10.0).hypot(py - 12.8);
        let woofer_ring = (woofer_dist - 2.75).abs() - 0.82;
        let woofer_cap = woofer_dist - 0.95;
        blend_over_rgba(
            &mut out,
            col,
            smooth_alpha(woofer_ring.min(woofer_cap), 1.0),
        );
        out
    })
}

fn render_menu_audio_png(c1: [u8; 3], c2: [u8; 3], active: bool) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, (px / n).clamp(0.0, 1.0));
        let mut out = [0u8; 4];

        // Speaker cone body (compact rounded left block + symmetric flared trapezoid horn)
        let sd_base = sd_rounded_box(px, py, 4.3, 10.0, 1.7, 2.2, 0.85);
        let dy = (py - 10.0).abs();
        let d_left = 5.4 - px;
        let d_right = px - 9.4;
        // Top slope from (5.4, 2.2) to (9.4, 5.1) in symmetric (px, dy) coordinates
        let slope_len = 4.0_f32.hypot(2.9);
        let d_slope = ((px - 5.4) * (-2.9) + (dy - 2.2) * 4.0) / slope_len;
        let inside_horn = d_left <= 0.0 && d_right <= 0.0 && d_slope <= 0.0;
        let edge_d = sd_segment(px, dy, 5.4, 0.0, 5.4, 2.2)
            .min(sd_segment(px, dy, 5.4, 2.2, 9.4, 5.1))
            .min(sd_segment(px, dy, 9.4, 0.0, 9.4, 5.1));
        let sd_horn = (if inside_horn { -edge_d } else { edge_d }) - 0.45;
        let sd_speaker = sd_base.min(sd_horn);

        let speaker_col = if active { [0x78, 0xC2, 0xFF] } else { col };
        blend_over_rgba(&mut out, speaker_col, smooth_alpha(sd_speaker, 1.02));

        // Twin acoustic waves projecting rightward
        let w1 = sd_arc_directed((px, py), (9.8, 10.0), 0.0, 0.72, 3.3, 0.85);
        let w2 = sd_arc_directed((px, py), (9.8, 10.0), 0.0, 0.68, 6.2, 0.85);
        blend_over_rgba(&mut out, col, smooth_alpha(w1, 1.02));
        blend_over_rgba(
            &mut out,
            col,
            smooth_alpha(w2, 1.02) * if active { 0.96 } else { 0.82 },
        );
        out
    })
}

fn render_menu_mirror_png(c1: [u8; 3], c2: [u8; 3], active: bool) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, ((px + py) / (2.0 * n)).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let sd_back = sd_rounded_box(px, py, 11.7, 7.7, 5.8, 4.1, 1.6);
        let sd_front = sd_rounded_box(px, py, 8.3, 11.5, 5.8, 4.1, 1.6);
        let back_ring = (sd_back.abs() - 0.88).max(-(sd_front - 1.35));
        blend_over_rgba(&mut out, col, smooth_alpha(back_ring, 1.05) * 0.82);
        if active {
            blend_over_rgba(&mut out, col, smooth_alpha(sd_front + 0.5, 1.0) * 0.34);
        }
        blend_over_rgba(&mut out, col, smooth_alpha(sd_front.abs() - 0.95, 1.05));
        out
    })
}

fn render_menu_extend_png(c1: [u8; 3], c2: [u8; 3], active: bool) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, (px / n).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let sd_left = sd_rounded_box(px, py, 5.1, 10.0, 3.6, 4.7, 1.4);
        let sd_right = sd_rounded_box(px, py, 14.9, 10.0, 3.6, 4.7, 1.4);
        blend_over_rgba(
            &mut out,
            col,
            smooth_alpha(sd_left.abs() - 0.85, 1.02) * 0.86,
        );
        if active {
            blend_over_rgba(&mut out, col, smooth_alpha(sd_right + 0.5, 1.0) * 0.34);
        }
        blend_over_rgba(&mut out, col, smooth_alpha(sd_right.abs() - 0.88, 1.02));
        let plus_h = sd_segment(px, py, 13.6, 10.0, 16.2, 10.0) - 0.68;
        let plus_v = sd_segment(px, py, 14.9, 8.7, 14.9, 11.3) - 0.68;
        blend_over_rgba(&mut out, col, smooth_alpha(plus_h.min(plus_v), 0.95));
        out
    })
}

fn render_menu_window_png(c1: [u8; 3], c2: [u8; 3], active: bool) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, ((px * 0.7 + py * 0.3) / n).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let sd_win = sd_rounded_box(px, py, 10.0, 10.0, 7.6, 6.2, 2.0);
        if active {
            blend_over_rgba(&mut out, col, smooth_alpha(sd_win + 0.6, 1.0) * 0.28);
        }
        blend_over_rgba(&mut out, col, smooth_alpha(sd_win.abs() - 0.95, 1.05));
        let bar_d = (sd_segment(px, py, 2.8, 7.2, 17.2, 7.2) - 0.75).max(sd_win);
        blend_over_rgba(&mut out, col, smooth_alpha(bar_d, 1.0) * 0.85);
        let d1 = (px - 5.3).hypot(py - 5.5) - 0.85;
        let d2 = (px - 7.8).hypot(py - 5.5) - 0.85;
        blend_over_rgba(&mut out, col, smooth_alpha(d1.min(d2), 0.95));
        out
    })
}

fn render_menu_stop_png(c1: [u8; 3], c2: [u8; 3]) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, ((px + py) / (2.0 * n)).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let ring_d = ((px - 10.0).hypot(py - 10.0) - 7.2).abs() - 0.95;
        blend_over_rgba(&mut out, col, smooth_alpha(ring_d, 1.05));
        let sq_d = sd_rounded_box(px, py, 10.0, 10.0, 2.8, 2.8, 0.85);
        blend_over_rgba(&mut out, col, smooth_alpha(sq_d, 1.05));
        out
    })
}

fn render_menu_ip_png(c1: [u8; 3], c2: [u8; 3]) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, (px / n).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let dist = (px - 10.0).hypot(py - 10.0);
        let outer_d = (dist - 7.2).abs() - 0.92;
        let meridian_d = (((px - 10.0) * 1.85).hypot(py - 10.0) - 7.1).abs() - 0.80;
        let equator_d = sd_segment(px, py, 3.0, 10.0, 17.0, 10.0) - 0.78;
        let inner_lines = meridian_d.min(equator_d).max(dist - 7.5);
        blend_over_rgba(&mut out, col, smooth_alpha(outer_d.min(inner_lines), 1.05));
        out
    })
}

fn render_menu_refresh_png(c1: [u8; 3], c2: [u8; 3]) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, ((px + py) / (2.0 * n)).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        let arc_d = sd_arc_directed((px, py), (10.0, 10.0), 3.04, 2.72, 6.3, 0.92);
        let wing1 = sd_segment(px, py, 15.8, 7.5, 12.9, 7.1) - 0.88;
        let wing2 = sd_segment(px, py, 15.8, 7.5, 16.2, 4.6) - 0.88;
        blend_over_rgba(
            &mut out,
            col,
            smooth_alpha(arc_d.min(wing1.min(wing2)), 1.02),
        );
        out
    })
}

fn render_menu_studio_png(c1: [u8; 3], c2: [u8; 3]) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, (px / n).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        for (ty, kx) in [(5.5f32, 13.2f32), (10.0, 7.0), (14.5, 12.2)] {
            let knob_dist = (px - kx).hypot(py - ty);
            let track_d = (sd_segment(px, py, 3.2, ty, 16.8, ty) - 0.80).max(-(knob_dist - 2.6));
            blend_over_rgba(&mut out, col, smooth_alpha(track_d, 1.0) * 0.78);
            blend_over_rgba(
                &mut out,
                col,
                smooth_alpha((knob_dist - 1.85).abs() - 0.82, 1.02),
            );
        }
        out
    })
}

fn render_menu_language_png(c1: [u8; 3], c2: [u8; 3]) -> Vec<u8> {
    let n = MENU_ICON_SIZE as f32;
    render_menu_canvas(|px, py| {
        let col = lerp_rgb(c1, c2, ((px + py) / (2.0 * n)).clamp(0.0, 1.0));
        let mut out = [0u8; 4];
        // Twin overlapping translation cards: back top-left badge + front bottom-right badge
        let sd_back = sd_rounded_box(px, py, 7.6, 7.6, 4.8, 4.4, 1.5);
        let sd_front = sd_rounded_box(px, py, 12.6, 12.6, 4.8, 4.4, 1.5);
        let back_ring = (sd_back.abs() - 0.85).max(-(sd_front - 1.15));
        blend_over_rgba(&mut out, col, smooth_alpha(back_ring, 1.02) * 0.85);
        // Subtle "A"-like chevron inside top-left card
        let leg_l = sd_segment(px, py, 5.4, 9.4, 7.4, 5.4) - 0.58;
        let leg_r = sd_segment(px, py, 7.4, 5.4, 9.4, 9.4) - 0.58;
        let bar_a = sd_segment(px, py, 6.2, 8.1, 8.6, 8.1) - 0.52;
        let glyph_back = leg_l.min(leg_r.min(bar_a)).max(-(sd_front - 1.15));
        blend_over_rgba(&mut out, col, smooth_alpha(glyph_back, 0.95) * 0.90);
        // Front bottom-right card outline + two horizontal script strokes
        blend_over_rgba(&mut out, col, smooth_alpha(sd_front.abs() - 0.90, 1.02));
        let line1 = sd_segment(px, py, 10.3, 11.4, 14.9, 11.4) - 0.58;
        let line2 = sd_segment(px, py, 11.0, 13.8, 14.2, 13.8) - 0.58;
        blend_over_rgba(&mut out, col, smooth_alpha(line1.min(line2), 0.95));
        out
    })
}

fn render_menu_quit_png(rgb: [u8; 3]) -> Vec<u8> {
    render_menu_canvas(|px, py| {
        let mut out = [0u8; 4];
        let arc_d = sd_arc_directed(
            (px, py),
            (10.0, 10.6),
            std::f32::consts::FRAC_PI_2,
            2.22,
            6.2,
            0.92,
        );
        let stem_d = sd_segment(px, py, 10.0, 3.2, 10.0, 9.6) - 0.95;
        blend_over_rgba(&mut out, rgb, smooth_alpha(arc_d.min(stem_d), 1.05));
        out
    })
}

/// Minimal zero-dependency RFC 2083 / RFC 1950 RGBA PNG encoder for `ksni` menu icons.
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((row_bytes + 1) * (height as usize));
    for row in 0..(height as usize) {
        raw.push(0u8); // Filter type 0 (None)
        let start = row * row_bytes;
        raw.extend_from_slice(&rgba[start..start + row_bytes]);
    }

    // Wrap raw scanlines in RFC 1950 zlib with uncompressed DEFLATE blocks (<= 65535B each)
    let mut zdata = Vec::with_capacity(raw.len() + 16);
    zdata.extend_from_slice(&[0x78, 0x01]);
    let chunks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        zdata.push(u8::from(is_last));
        let len = chunk.len() as u16;
        let nlen = !len;
        zdata.extend_from_slice(&len.to_le_bytes());
        zdata.extend_from_slice(&nlen.to_le_bytes());
        zdata.extend_from_slice(chunk);
    }
    zdata.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zdata.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // 8-bit depth
    ihdr[9] = 6; // RGBA color type
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zdata);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in tag.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    (s2 << 16) | s1
}

/// Renders a visual contact sheet (`650 × 340` PNG) of all Wayland window, multi-DPI top-bar,
/// and `20×20` (`1×` + `2×` magnified) `ksni` menu glyphs for `THROWBEAM_UI_PREVIEW_DIR` (`07_tray_icons.png`).
#[cfg(test)]
pub(crate) fn render_tray_icon_sheet_png() -> Vec<u8> {
    const W: usize = 650;
    const H: usize = 340;

    fn decode_menu_png_20x20(png: &[u8]) -> Vec<u8> {
        const RAW_LEN: usize = (MENU_ICON_SIZE * 4 + 1) * MENU_ICON_SIZE;
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[37..41], b"IDAT");
        let block_len = u16::from_le_bytes([png[44], png[45]]) as usize;
        assert_eq!(block_len, RAW_LEN);
        let raw = &png[48..48 + RAW_LEN];
        let mut rgba = Vec::with_capacity(MENU_ICON_SIZE * MENU_ICON_SIZE * 4);
        for row in 0..MENU_ICON_SIZE {
            let start = row * (MENU_ICON_SIZE * 4 + 1);
            assert_eq!(raw[start], 0);
            rgba.extend_from_slice(&raw[start + 1..start + 1 + MENU_ICON_SIZE * 4]);
        }
        rgba
    }

    fn blit_rgba(
        canvas: &mut [u8],
        dst_xy: (usize, usize),
        src: &[u8],
        src_wh: (usize, usize),
        scale: usize,
    ) {
        let (dx, dy) = dst_xy;
        let (sw, sh) = src_wh;
        for sy in 0..sh {
            for sx in 0..sw {
                let si = (sy * sw + sx) * 4;
                let sa = src[si + 3] as f32 / 255.0;
                if sa <= 0.001 {
                    continue;
                }
                let src_rgb = [src[si], src[si + 1], src[si + 2]];
                for oy in 0..scale {
                    for ox in 0..scale {
                        let tx = dx + sx * scale + ox;
                        let ty = dy + sy * scale + oy;
                        if tx < W && ty < H {
                            let di = (ty * W + tx) * 4;
                            let mut dst =
                                [canvas[di], canvas[di + 1], canvas[di + 2], canvas[di + 3]];
                            blend_over_rgba(&mut dst, src_rgb, sa);
                            canvas[di..di + 4].copy_from_slice(&dst);
                        }
                    }
                }
            }
        }
    }

    fn blit_argb_icon(canvas: &mut [u8], dst_xy: (usize, usize), icon: &Icon) {
        let sw = icon.width as usize;
        let sh = icon.height as usize;
        let mut rgba = vec![0u8; sw * sh * 4];
        for (i, px) in icon.data.as_chunks::<4>().0.iter().enumerate() {
            rgba[i * 4] = px[1];
            rgba[i * 4 + 1] = px[2];
            rgba[i * 4 + 2] = px[3];
            rgba[i * 4 + 3] = px[0];
        }
        blit_rgba(canvas, dst_xy, &rgba, (sw, sh), 1);
    }

    fn paint_card(
        canvas: &mut [u8],
        bounds: (usize, usize, usize, usize),
        r: f32,
        fill: [u8; 3],
        border: [u8; 3],
    ) {
        let (x0, y0, w, h) = bounds;
        let cx = x0 as f32 + w as f32 * 0.5;
        let cy = y0 as f32 + h as f32 * 0.5;
        let hw = w as f32 * 0.5;
        let hh = h as f32 * 0.5;
        for y in y0.saturating_sub(2)..(y0 + h + 2).min(H) {
            for x in x0.saturating_sub(2)..(x0 + w + 2).min(W) {
                let px = x as f32 + 0.5;
                let py = y as f32 + 0.5;
                let sd = sd_rounded_box(px, py, cx, cy, hw, hh, r);
                let fill_a = smooth_alpha(sd, 1.0);
                if fill_a > 0.001 {
                    let di = (y * W + x) * 4;
                    let mut dst = [canvas[di], canvas[di + 1], canvas[di + 2], canvas[di + 3]];
                    blend_over_rgba(&mut dst, fill, fill_a);
                    let border_a = smooth_alpha(sd.abs() - 0.55, 1.0) * fill_a;
                    blend_over_rgba(&mut dst, border, border_a);
                    canvas[di..di + 4].copy_from_slice(&dst);
                }
            }
        }
    }

    let mut canvas = vec![0u8; W * H * 4];
    for px in canvas.as_chunks_mut::<4>().0 {
        *px = [0x14, 0x18, 0x20, 0xFF];
    }

    // Outer Studio Contact Sheet
    paint_card(
        &mut canvas,
        (12, 12, W - 24, H - 24),
        24.0,
        [0x24, 0x2B, 0x37],
        [0x3E, 0x48, 0x59],
    );

    // Row 1: 64x64 Window Squircle + Idle Top-Bar (48, 32, 24, 22, 16) + Active Top-Bar (48, 32, 24, 22, 16)
    paint_card(
        &mut canvas,
        (26, 26, 92, 88),
        16.0,
        [0x1B, 0x21, 0x2C],
        [0x36, 0x40, 0x52],
    );
    let win_rgba = render_throwbeam_window_icon_rgba(64);
    blit_rgba(&mut canvas, (40, 38), &win_rgba, (64, 64), 1);

    paint_card(
        &mut canvas,
        (132, 26, 238, 88),
        16.0,
        [0x1B, 0x21, 0x2C],
        [0x36, 0x40, 0x52],
    );
    blit_argb_icon(&mut canvas, (146, 46), &render_tray_icon_sized(48, false));
    blit_argb_icon(&mut canvas, (212, 54), &render_tray_icon_sized(32, false));
    blit_argb_icon(&mut canvas, (262, 58), &render_tray_icon_sized(24, false));
    blit_argb_icon(&mut canvas, (304, 59), &render_tray_icon_sized(22, false));
    blit_argb_icon(&mut canvas, (340, 62), &render_tray_icon_sized(16, false));

    paint_card(
        &mut canvas,
        (384, 26, 240, 88),
        16.0,
        [0x1B, 0x21, 0x2C],
        [0x37, 0x70, 0x80],
    );
    blit_argb_icon(&mut canvas, (399, 46), &render_tray_icon_sized(48, true));
    blit_argb_icon(&mut canvas, (465, 54), &render_tray_icon_sized(32, true));
    blit_argb_icon(&mut canvas, (515, 58), &render_tray_icon_sized(24, true));
    blit_argb_icon(&mut canvas, (557, 59), &render_tray_icon_sized(22, true));
    blit_argb_icon(&mut canvas, (593, 62), &render_tray_icon_sized(16, true));

    // Rows 2, 3 & 4: All 21 20x20 Menu Glyphs (each shown at 2x = 40x40 + 1x = 20x20)
    let menu = TrayMenuIcons::generate();
    let all_menu_pngs = [
        &menu.brand_idle,
        &menu.brand_live,
        &menu.searching,
        &menu.tv_idle,
        &menu.tv_live,
        &menu.speaker_idle,
        &menu.speaker_live,
        &menu.mode_mirror_idle,
        &menu.mode_mirror_live,
        &menu.mode_extend_idle,
        &menu.mode_extend_live,
        &menu.mode_window_idle,
        &menu.mode_window_live,
        &menu.mode_audio_idle,
        &menu.mode_audio_live,
        &menu.stop_coral,
        &menu.ip_cyan,
        &menu.refresh_cyan,
        &menu.studio_indigo,
        &menu.language_slate,
        &menu.quit_slate,
    ];

    for (idx, png_bytes) in all_menu_pngs.iter().enumerate() {
        let col = idx % 8;
        let row = idx / 8;
        let cx = 26 + col * 75;
        let cy = 128 + row * 64;
        paint_card(
            &mut canvas,
            (cx, cy, 69, 56),
            12.0,
            [0x1B, 0x21, 0x2C],
            [0x36, 0x40, 0x52],
        );
        let glyph_rgba = decode_menu_png_20x20(png_bytes);
        blit_rgba(
            &mut canvas,
            (cx + 5, cy + 8),
            &glyph_rgba,
            (MENU_ICON_SIZE, MENU_ICON_SIZE),
            2,
        );
        blit_rgba(
            &mut canvas,
            (cx + 46, cy + 18),
            &glyph_rgba,
            (MENU_ICON_SIZE, MENU_ICON_SIZE),
            1,
        );
    }

    encode_rgba_png(W as u32, H as u32, &canvas)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use throwbeam_core::{AirPlayFeatures, AirPlayStatusFlags, DiscoverySource};

    fn sample_device(id: &str, name: &str, host_name: &str, model: &str) -> DiscoveredDevice {
        DiscoveredDevice {
            id: id.to_string(),
            name: name.to_string(),
            host_name: host_name.to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            port: 7000,
            model: model.to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SCREEN_MIRRORING),
            status_flags: AirPlayStatusFlags::default(),
            public_key_hex: None,
            pairing_id: None,
            source_version: None,
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::MdnsMulticast,
        }
    }

    #[test]
    fn test_friendly_device_name_macos_style_strips_local_and_never_leaks_model() {
        let normal = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            "Living-Room.local.",
            "AppleTV11,1",
        );
        assert_eq!(friendly_device_name(&normal), "Living Room");

        let with_model_suffix = sample_device(
            "AA:BB:CC:DD:EE:02",
            "Living Room (AppleTV11,1)",
            "Living-Room.local",
            "AppleTV11,1",
        );
        assert_eq!(friendly_device_name(&with_model_suffix), "Living Room");

        let spaced_model_suffix = sample_device(
            "AA:BB:CC:DD:EE:03",
            "Office TV (AppleTV 14,1)",
            "Office-TV.local",
            "Unknown",
        );
        assert_eq!(friendly_device_name(&spaced_model_suffix), "Office TV");

        // User-facing Bonjour collision numbers like "(2)" must remain intact
        let numbered = sample_device(
            "AA:BB:CC:DD:EE:04",
            "Living Room (2)",
            "Living-Room-2.local",
            "AppleTV11,1",
        );
        assert_eq!(friendly_device_name(&numbered), "Living Room (2)");

        // Hostname fallback strips trailing dot & case-insensitive .local and normalizes hyphens
        let host_fallback = sample_device(
            "AA:BB:CC:DD:EE:05",
            "   ",
            "Conference-Room-TV.LOCAL.",
            "AppleTV11,1",
        );
        assert_eq!(friendly_device_name(&host_fallback), "Conference Room TV");

        // IP fallback when both name and hostname are empty / ".local" / bare service domain
        let ip_fallback = sample_device("AA:BB:CC:DD:EE:06", "", ".local", "AppleTV11,1");
        assert_eq!(friendly_device_name(&ip_fallback), "192.0.2.55");
        let bare_svc = sample_device(
            "AA:BB:CC:DD:EE:07",
            "_airplay._tcp.local.",
            "_raop._tcp.local",
            "AppleTV11,1",
        );
        assert_eq!(friendly_device_name(&bare_svc), "192.0.2.55");
    }

    #[test]
    fn test_tray_icon_multi_res_uses_big_endian_argb32_and_never_clips_edges() {
        let svg_to_tray_px = |sz: usize, gx: f32, gy: f32| -> (usize, usize) {
            let s = sz as f32;
            let layout = tray_icon_layout(sz);
            let px = (s * 0.5 + (gx - layout.glyph_cx) / layout.svg_per_px)
                .floor()
                .clamp(0.0, s - 1.0) as usize;
            let py = (s * 0.5 + (gy - layout.glyph_cy) / layout.svg_per_px)
                .floor()
                .clamp(0.0, s - 1.0) as usize;
            (px, py)
        };

        for sz in [16usize, 20, 22, 24, 32, 48] {
            let idle = render_tray_icon_sized(sz, false);
            let live = render_tray_icon_sized(sz, true);
            assert_ne!(
                idle.data, live.data,
                "idle and active tray icons must be visually distinct at size={sz}"
            );

            for (active, icon) in [(false, &idle), (true, &live)] {
                assert_eq!(icon.width, sz as i32);
                assert_eq!(icon.height, sz as i32);
                assert_eq!(icon.data.len(), sz * sz * 4);

                // All 4 outer corner pixels remain fully transparent (proves zero edge clipping)
                for (cx, cy) in [(0, 0), (sz - 1, 0), (0, sz - 1), (sz - 1, sz - 1)] {
                    let c_idx = (cy * sz + cx) * 4;
                    assert_eq!(
                        &icon.data[c_idx..c_idx + 4],
                        &[0, 0, 0, 0],
                        "corner ({cx},{cy}) clipped at size={sz}, active={active}"
                    );
                }

                // Top and bottom canvas rows remain fully transparent (never flat-clipped vertically)
                for x in 0..sz {
                    assert_eq!(
                        icon.data[x * 4],
                        0,
                        "top row pixel ({x},0) clipped at size={sz}, active={active}"
                    );
                    assert_eq!(
                        icon.data[((sz - 1) * sz + x) * 4],
                        0,
                        "bottom row pixel ({x},{}) clipped at size={sz}, active={active}",
                        sz - 1
                    );
                }

                // Verify full-bleed horizontal coverage (~96% usable span) without hard outer-edge clipping
                let mut min_opaque_x = sz;
                let mut max_opaque_x = 0usize;
                for y in 0..sz {
                    for x in 0..sz {
                        let a = icon.data[(y * sz + x) * 4];
                        if a > 24 {
                            min_opaque_x = min_opaque_x.min(x);
                            max_opaque_x = max_opaque_x.max(x);
                        }
                    }
                    // Extreme outer columns never hit flat 255 hard-clipped walls
                    assert!(
                        icon.data[(y * sz) * 4] < 240,
                        "left edge hard-clipped at (0,{y}), size={sz}, active={active}"
                    );
                    assert!(
                        icon.data[(y * sz + (sz - 1)) * 4] < 240,
                        "right edge hard-clipped at ({},{y}), size={sz}, active={active}",
                        sz - 1
                    );
                }
                let span_px = max_opaque_x.saturating_sub(min_opaque_x) + 1;
                assert!(
                    (span_px as f32) >= (sz as f32) * 0.92,
                    "expected full-bleed >=92% horizontal glyph span at size={sz}, got {span_px}/{sz}"
                );

                // Top horizontal bezel of open display frame is opaque pure white in both idle & active
                let (top_x, top_y) = svg_to_tray_px(sz, 66.0, 30.0);
                let top_idx = (top_y * sz + top_x) * 4;
                assert!(
                    icon.data[top_idx] > 210,
                    "expected opaque top display bezel at size={sz}, active={active}, got alpha={}",
                    icon.data[top_idx]
                );
                assert!(
                    icon.data[top_idx + 1] > 245
                        && icon.data[top_idx + 2] > 245
                        && icon.data[top_idx + 3] > 245,
                    "expected crisp pure white open display bezel at size={sz}, active={active}, got ARGB={:?}",
                    &icon.data[top_idx..top_idx + 4]
                );

                // Bottom-left ThrowBeam origin dot is opaque with crisp white (idle) vs glowing cyan (active)
                let (dot_x, dot_y) = svg_to_tray_px(sz, 27.91, 95.49);
                let dot_idx = (dot_y * sz + dot_x) * 4;
                assert!(
                    icon.data[dot_idx] > 210,
                    "expected opaque ThrowBeam origin dot at size={sz}, active={active}, got alpha={}",
                    icon.data[dot_idx]
                );
                if active {
                    assert!(
                        icon.data[dot_idx + 2] > 215
                            && icon.data[dot_idx + 3] > 245
                            && icon.data[dot_idx + 3] > icon.data[dot_idx + 1] + 100,
                        "expected glowing bright cyan active origin dot (#68E8FF) at size={sz}, got ARGB={:?}",
                        &icon.data[dot_idx..dot_idx + 4]
                    );
                } else {
                    assert!(
                        icon.data[dot_idx + 1] > 245
                            && icon.data[dot_idx + 2] > 245
                            && icon.data[dot_idx + 3] > 245,
                        "expected pure white idle origin dot at size={sz}, got ARGB={:?}",
                        &icon.data[dot_idx..dot_idx + 4]
                    );
                }

                // Diagonal ThrowBeam wedge center is opaque and electric sky-cyan when active
                let (beam_x, beam_y) = svg_to_tray_px(sz, 66.0, 60.0);
                let beam_idx = (beam_y * sz + beam_x) * 4;
                assert!(
                    icon.data[beam_idx] > 220,
                    "expected opaque ThrowBeam diagonal beam at size={sz}, active={active}, got alpha={}",
                    icon.data[beam_idx]
                );
                if active {
                    assert!(
                        icon.data[beam_idx + 3] > 240
                            && icon.data[beam_idx + 3] > icon.data[beam_idx + 1] + 100,
                        "expected luminous electric sky-cyan active beam (B >> R) at size={sz}, got ARGB={:?}",
                        &icon.data[beam_idx..beam_idx + 4]
                    );
                } else {
                    let r = icon.data[beam_idx + 1];
                    let g = icon.data[beam_idx + 2];
                    let b = icon.data[beam_idx + 3];
                    assert!(
                        r > 215 && g > 225 && b > 240 && b.saturating_sub(r) < 35,
                        "expected bright crisp white/silver idle beam at size={sz}, got ARGB={:?}",
                        &icon.data[beam_idx..beam_idx + 4]
                    );
                }

                // Crisp visible gap between top bezel and beam wedge at >=22px
                if sz >= 22 {
                    let (inner_x, inner_y) = svg_to_tray_px(sz, 70.0, 38.8);
                    let inner_idx = (inner_y * sz + inner_x) * 4;
                    assert!(
                        icon.data[inner_idx] < 96,
                        "expected crisp separation gap between bezel and beam at size={sz}, active={active}, got alpha={}",
                        icon.data[inner_idx]
                    );
                }

                // Open bottom-left frame opening below the beam remains transparent at >=24px
                if sz >= 24 {
                    let (gap_x, gap_y) = svg_to_tray_px(sz, 56.0, 95.0);
                    let gap_idx = (gap_y * sz + gap_x) * 4;
                    assert!(
                        icon.data[gap_idx] < 32,
                        "expected transparent bottom-left open frame gap at size={sz}, active={active}, got alpha={}",
                        icon.data[gap_idx]
                    );
                }
            }
        }

        let active_24 = render_tray_icon_argb32(true);
        assert_eq!(active_24.data.len(), 24 * 24 * 4);

        // 64x64 Window icon matches official assets/com.throwbeam.ThrowBeam.svg logo
        let win_rgba = render_throwbeam_window_icon_rgba(64);
        assert_eq!(win_rgba.len(), 64 * 64 * 4);
        assert_eq!(&win_rgba[0..4], &[0, 0, 0, 0]);

        // Squircle background at (8, 8) -> SVG (17, 17): opaque dark navy (#1A2D50 -> #0E1A30)
        let bg_i = (8 * 64 + 8) * 4;
        assert_eq!(win_rgba[bg_i + 3], 255);
        assert!(
            win_rgba[bg_i + 2] > win_rgba[bg_i + 1]
                && win_rgba[bg_i + 1] > win_rgba[bg_i]
                && win_rgba[bg_i + 2] < 100,
            "expected dark navy squircle fill at (8,8), got RGBA={:?}",
            &win_rgba[bg_i..bg_i + 4]
        );

        // Cyan origin dot at (13, 47) -> SVG (27, 95): #38BDF8
        let dot_wi = (47 * 64 + 13) * 4;
        assert_eq!(win_rgba[dot_wi + 3], 255);
        assert!(
            win_rgba[dot_wi] < 90 && win_rgba[dot_wi + 1] > 160 && win_rgba[dot_wi + 2] > 220,
            "expected #38BDF8 cyan origin dot at (13,47), got RGBA={:?}",
            &win_rgba[dot_wi..dot_wi + 4]
        );

        // Two-facet diagonal beam: upper facet (31, 27) brighter cyan than lower facet (37, 32)
        let upper_i = (27 * 64 + 31) * 4;
        let lower_i = (32 * 64 + 37) * 4;
        assert_eq!(win_rgba[upper_i + 3], 255);
        assert_eq!(win_rgba[lower_i + 3], 255);
        assert!(
            win_rgba[upper_i + 2] > 235
                && win_rgba[lower_i + 2] > 235
                && win_rgba[upper_i + 1] > win_rgba[lower_i + 1] + 25,
            "expected distinct upper/lower cyan beam facets, upper={:?}, lower={:?}",
            &win_rgba[upper_i..upper_i + 4],
            &win_rgba[lower_i..lower_i + 4]
        );

        // Crisp white open display bezel along top bar at (33, 15) -> SVG (67, 31)
        let bezel_i = (15 * 64 + 33) * 4;
        assert_eq!(
            &win_rgba[bezel_i..bezel_i + 4],
            &[255, 255, 255, 255],
            "expected crisp white open display bezel at (33,15)"
        );
    }

    #[test]
    fn test_all_menu_rgba_pngs_are_valid_20x20_icons() {
        let icons = TrayMenuIcons::generate();
        for png in [
            &icons.brand_idle,
            &icons.brand_live,
            &icons.searching,
            &icons.tv_idle,
            &icons.tv_live,
            &icons.speaker_idle,
            &icons.speaker_live,
            &icons.mode_mirror_idle,
            &icons.mode_mirror_live,
            &icons.mode_extend_idle,
            &icons.mode_extend_live,
            &icons.mode_window_idle,
            &icons.mode_window_live,
            &icons.mode_audio_idle,
            &icons.mode_audio_live,
            &icons.stop_coral,
            &icons.ip_cyan,
            &icons.refresh_cyan,
            &icons.studio_indigo,
            &icons.language_slate,
            &icons.quit_slate,
        ] {
            assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
            assert_eq!(&png[12..16], b"IHDR");
            assert_eq!(&png[16..20], &20u32.to_be_bytes());
            assert_eq!(&png[20..24], &20u32.to_be_bytes());
            assert_eq!(png[24], 8);
            assert_eq!(png[25], 6);
            assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        }
    }

    #[test]
    fn test_tray_menu_per_receiver_dropdown_and_zero_idle_clutter() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut tray = ThrowBeamTray::new(tx, Locale::En);
        let living_room = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            "Living-Room.local",
            "AppleTV11,1",
        );
        let bedroom = sample_device(
            "AA:BB:CC:DD:EE:02",
            "Bedroom",
            "Bedroom.local",
            "AppleTV14,1",
        );
        tray.discovered_devices = vec![living_room.clone(), bedroom];

        // Idle menu: per-device SubMenus, compact Language SubMenu, zero global Capture Mode item,
        // zero disabled Stop item, zero model/demo text
        let idle_menu = tray.menu();
        let mut top_labels = Vec::new();
        let mut saw_language_submenu = false;
        for item in &idle_menu {
            match item {
                MenuItem::Standard(s) => top_labels.push(s.label.clone()),
                MenuItem::SubMenu(sub) => {
                    top_labels.push(sub.label.clone());
                    assert!(!sub.icon_data.is_empty());
                    if sub.label == "Language" {
                        saw_language_submenu = true;
                        assert_eq!(sub.submenu.len(), Locale::all().len());
                        let lang_labels: Vec<String> = sub
                            .submenu
                            .iter()
                            .filter_map(|i| match i {
                                MenuItem::Standard(s) => Some(s.label.clone()),
                                _ => None,
                            })
                            .collect();
                        assert!(lang_labels.iter().any(|l| l == "English   ✓"));
                        assert!(lang_labels.iter().any(|l| l == "Español"));
                        assert!(lang_labels.iter().any(|l| l == "日本語"));
                    } else {
                        assert_eq!(sub.submenu.len(), 4);
                        for child in &sub.submenu {
                            if let MenuItem::Standard(cs) = child {
                                assert!(!cs.icon_data.is_empty());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        assert!(saw_language_submenu, "Language submenu must be present");
        assert_eq!(tray.title(), "ThrowBeam");
        assert!(top_labels.iter().any(|l| l == "ThrowBeam · Ready"));
        assert!(top_labels.iter().any(|l| l == "ThrowBeam Controls…"));
        assert!(top_labels.iter().any(|l| l == "Quit ThrowBeam"));
        assert!(!top_labels
            .iter()
            .any(|l| l.to_ascii_lowercase().contains("airplay")));
        assert!(top_labels.iter().any(|l| l == "Living Room"));
        assert!(top_labels.iter().any(|l| l == "Bedroom"));
        assert!(!top_labels.iter().any(|l| l.contains("AppleTV")));
        assert!(!top_labels
            .iter()
            .any(|l| l.contains("Demo") || l.contains("Loopback")));
        assert!(!top_labels.iter().any(|l| l.contains("Capture Mode")));
        assert!(!top_labels.iter().any(|l| l.contains("Stop")));

        // Active SingleWindow session on Living Room: shows Change Shared Window + Disconnect under Living Room
        tray.is_casting = true;
        tray.active_device_id = Some(living_room.id);
        tray.active_target_name = Some("Living Room".to_string());
        tray.active_mode = CaptureModeChoice::SingleWindow;
        assert_eq!(tray.title(), "ThrowBeam — Living Room (Window)");

        let active_menu = tray.menu();
        let active_sub = active_menu
            .iter()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label.starts_with("Living Room") => Some(sub),
                _ => None,
            })
            .expect("Living Room submenu present");
        assert_eq!(active_sub.label, "Living Room   ·   Window");
        let sub_labels: Vec<String> = active_sub
            .submenu
            .iter()
            .filter_map(|i| match i {
                MenuItem::Standard(s) => Some(s.label.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            sub_labels,
            vec![
                "Mirror Display",
                "Extend Display",
                "Change Shared Window…   ✓",
                "Stream Audio Only",
                "Disconnect",
            ]
        );
    }

    #[test]
    fn test_tray_menu_audio_only_speaker_shows_only_audio_mode_and_speaker_icon() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut tray = ThrowBeamTray::new(tx, Locale::En);
        let mut speaker = sample_device(
            "AA:BB:CC:DD:EE:99",
            "Kitchen Speaker",
            "Kitchen-Speaker.local",
            "AudioAccessory5,1",
        );
        speaker.features = AirPlayFeatures(
            AirPlayFeatures::AUDIO
                | AirPlayFeatures::AUDIO_ALAC
                | AirPlayFeatures::SUPPORTS_COREUTILS_PAIRING,
        );
        speaker.max_display_mode = None;
        assert!(speaker.is_audio_only());

        tray.discovered_devices = vec![speaker.clone()];
        let idle_menu = tray.menu();
        let mut spk_sub = idle_menu
            .into_iter()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label == "Kitchen Speaker" => Some(sub),
                _ => None,
            })
            .expect("Kitchen Speaker submenu present");
        assert_eq!(spk_sub.icon_data, tray.menu_icons.speaker_idle);
        assert_eq!(
            spk_sub.submenu.len(),
            1,
            "audio-only speaker must expose ONLY AudioOnly mode (never Mirror/Extend/Window)"
        );

        let only_item = match spk_sub.submenu.first_mut() {
            Some(MenuItem::Standard(s)) => s,
            _ => panic!("expected single StandardItem for AudioOnly"),
        };
        assert_eq!(only_item.label, "Stream Audio Only");
        assert_eq!(only_item.icon_data, tray.menu_icons.mode_audio_idle);
        (only_item.activate)(&mut tray);
        match rx.try_recv().expect("AudioOnly command emitted") {
            TrayCommand::CastWithMode { device, mode } => {
                assert_eq!(device.id, speaker.id);
                assert_eq!(mode, CaptureModeChoice::AudioOnly);
                assert!(mode.is_audio_only());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Active AudioOnly session on speaker -> speaker_live icon, active badge, checkmark + Disconnect
        tray.is_casting = true;
        tray.active_device_id = Some(speaker.id);
        tray.active_target_name = Some("Kitchen Speaker".to_string());
        tray.active_mode = CaptureModeChoice::AudioOnly;
        assert_eq!(tray.title(), "ThrowBeam — Kitchen Speaker (Audio Only)");

        let active_menu = tray.menu();
        let active_sub = active_menu
            .iter()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label.starts_with("Kitchen Speaker") => Some(sub),
                _ => None,
            })
            .expect("active speaker submenu");
        assert_eq!(active_sub.label, "Kitchen Speaker   ·   Audio Only");
        assert_eq!(active_sub.icon_data, tray.menu_icons.speaker_live);
        let sub_labels: Vec<String> = active_sub
            .submenu
            .iter()
            .filter_map(|i| match i {
                MenuItem::Standard(s) => Some(s.label.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(sub_labels, vec!["Stream Audio Only   ✓", "Disconnect"]);
    }

    #[test]
    fn test_tray_menu_empty_discovery_states_and_zero_airplay_branding() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut tray = ThrowBeamTray::new(tx, Locale::En);

        let extract_standard = |menu: &[MenuItem<ThrowBeamTray>]| -> Vec<(String, bool)> {
            menu.iter()
                .filter_map(|item| match item {
                    MenuItem::Standard(s) => Some((s.label.clone(), s.enabled)),
                    _ => None,
                })
                .collect()
        };

        // 1. Scanning + empty -> "Searching for Receivers…", Refresh disabled while in flight
        tray.discovery_state = DiscoveryState::Scanning;
        let scanning_items = extract_standard(&tray.menu());
        assert!(scanning_items
            .iter()
            .any(|(l, en)| l == "Searching for Receivers…" && !en));
        assert!(scanning_items
            .iter()
            .any(|(l, en)| l == "Refresh Receivers" && !en));

        // 2. Ready + empty -> "No receivers found", Refresh re-enabled
        tray.discovery_state = DiscoveryState::Ready;
        let ready_items = extract_standard(&tray.menu());
        assert!(ready_items
            .iter()
            .any(|(l, en)| l == "No receivers found" && !en));
        assert!(!ready_items
            .iter()
            .any(|(l, _)| l.contains("Searching for Receivers")));
        assert!(ready_items
            .iter()
            .any(|(l, en)| l == "Refresh Receivers" && *en));

        // 3. Error + empty -> concise calm hint mentioning Refresh & Connect by IP
        tray.discovery_state = DiscoveryState::Error("socket unavailable".to_string());
        let err_items = extract_standard(&tray.menu());
        assert!(err_items
            .iter()
            .any(|(l, en)| l.contains("Refresh") && l.contains("Connect by IP") && !en));
        assert!(err_items
            .iter()
            .any(|(l, en)| l == "Refresh Receivers" && *en));

        // Guardrail: zero user-facing AirPlay strings across all states
        for (label, _) in scanning_items
            .into_iter()
            .chain(ready_items)
            .chain(err_items)
        {
            assert!(
                !label.to_ascii_lowercase().contains("airplay"),
                "unexpected legacy branding in tray label: {label}"
            );
        }
    }

    #[test]
    fn test_tray_language_submenu_emits_set_locale_and_localizes_all_locales() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut tray = ThrowBeamTray::new(tx, Locale::En);
        let menu = tray.menu();
        let mut lang_sub = menu
            .into_iter()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label == "Language" => Some(sub),
                _ => None,
            })
            .expect("Language submenu present");

        // Trigger the "Español" item and confirm TrayCommand::SetLocale(Locale::Es) is emitted
        let es_item = lang_sub
            .submenu
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::Standard(s) if s.label == "Español" => Some(s),
                _ => None,
            })
            .expect("Español entry present");
        (es_item.activate)(&mut tray);
        let cmd = rx.try_recv().expect("SetLocale command sent");
        assert!(matches!(cmd, TrayCommand::SetLocale(Locale::Es)));

        // Every locale renders a non-empty, AirPlay-free tray menu with its active checkmark
        for &loc in Locale::all() {
            tray.locale = loc;
            tray.status_line = loc.tray_status_ready().to_string();
            let loc_menu = tray.menu();
            let active_lang = format!("{}   ✓", loc.native_name());
            let mut found_active = false;
            for item in &loc_menu {
                match item {
                    MenuItem::Standard(s) => {
                        assert!(!s.label.trim().is_empty());
                        assert!(!s.label.to_ascii_lowercase().contains("airplay"));
                    }
                    MenuItem::SubMenu(sub) => {
                        assert!(!sub.label.trim().is_empty());
                        assert!(!sub.label.to_ascii_lowercase().contains("airplay"));
                        if sub.label == loc.tray_language() {
                            for child in &sub.submenu {
                                if let MenuItem::Standard(cs) = child {
                                    if cs.label == active_lang {
                                        found_active = true;
                                    }
                                    assert!(!cs.label.to_ascii_lowercase().contains("airplay"));
                                }
                            }
                        }
                    }
                    MenuItem::Checkmark(c) => {
                        assert!(!c.label.trim().is_empty());
                        assert!(!c.label.to_ascii_lowercase().contains("airplay"));
                        assert!(!c.label.to_ascii_lowercase().contains("apple"));
                    }
                    _ => {}
                }
            }
            assert!(
                found_active,
                "active locale indicator '{active_lang}' missing for {loc:?}"
            );
        }
    }

    #[test]
    fn test_detect_sandboxed_dbus_env() {
        assert!(!detect_sandboxed_dbus_env(false, None, None, None));
        assert!(!detect_sandboxed_dbus_env(
            false,
            Some(OsStr::new("")),
            Some(OsStr::new("")),
            Some(OsStr::new("")),
        ));
        assert!(!detect_sandboxed_dbus_env(
            false,
            Some(OsStr::new("   ")),
            Some(OsStr::new("\t")),
            Some(OsStr::new("\n ")),
        ));

        assert!(detect_sandboxed_dbus_env(true, None, None, None));
        assert!(detect_sandboxed_dbus_env(
            false,
            Some(OsStr::new("com.throwbeam.ThrowBeam")),
            None,
            None,
        ));
        assert!(detect_sandboxed_dbus_env(
            true,
            Some(OsStr::new("com.throwbeam.ThrowBeam")),
            None,
            None,
        ));
        assert!(detect_sandboxed_dbus_env(
            false,
            None,
            Some(OsStr::new("/snap/throwbeam/1")),
            None,
        ));
        assert!(detect_sandboxed_dbus_env(
            false,
            None,
            None,
            Some(OsStr::new("throwbeam")),
        ));
        assert!(detect_sandboxed_dbus_env(
            false,
            Some(OsStr::new("")),
            Some(OsStr::new("/snap/throwbeam/1")),
            Some(OsStr::new("")),
        ));
    }

    #[test]
    fn test_tray_menu_start_at_login_checkmark_state_and_activation() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut tray = ThrowBeamTray::new(tx, Locale::En);
        assert!(
            !tray.autostart_enabled && !tray.autostart_busy,
            "ThrowBeamTray::new must default autostart flags to false without touching disk"
        );

        // Verify Start at Login checkmark sits right above Language and Quit
        let mut menu = tray.menu();
        let checkmark_idx = menu
            .iter()
            .position(|item| matches!(item, MenuItem::Checkmark(c) if c.label == "Start at Login"))
            .expect("Start at Login CheckmarkItem must be present");
        let lang_idx = menu
            .iter()
            .position(|item| matches!(item, MenuItem::SubMenu(s) if s.label == "Language"))
            .expect("Language submenu must be present");
        let quit_idx = menu
            .iter()
            .position(|item| matches!(item, MenuItem::Standard(s) if s.label == "Quit ThrowBeam"))
            .expect("Quit item must be present");
        assert_eq!(
            checkmark_idx + 1,
            lang_idx,
            "Start at Login checkmark must sit directly above Language"
        );
        assert!(
            lang_idx < quit_idx,
            "Start at Login and Language must sit above Quit"
        );

        // Disabled -> unchecked & enabled; activating requests SetAutostart(true)
        let MenuItem::Checkmark(ref mut item_off) = menu[checkmark_idx] else {
            panic!("expected CheckmarkItem");
        };
        assert!(!item_off.checked);
        assert!(item_off.enabled);
        (item_off.activate)(&mut tray);
        assert!(matches!(
            rx.try_recv().expect("SetAutostart(true) emitted"),
            TrayCommand::SetAutostart(true)
        ));

        // Enabled -> checked & enabled; activating requests SetAutostart(false)
        tray.autostart_enabled = true;
        let mut menu_on = tray.menu();
        let item_on = menu_on
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::Checkmark(c) if c.label == "Start at Login" => Some(c),
                _ => None,
            })
            .expect("Start at Login CheckmarkItem present when enabled");
        assert!(item_on.checked);
        assert!(item_on.enabled);
        (item_on.activate)(&mut tray);
        assert!(matches!(
            rx.try_recv().expect("SetAutostart(false) emitted"),
            TrayCommand::SetAutostart(false)
        ));

        // Busy -> disabled & activating does not enqueue a duplicate command
        tray.autostart_busy = true;
        let mut menu_busy = tray.menu();
        let item_busy = menu_busy
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::Checkmark(c) if c.label == "Start at Login" => Some(c),
                _ => None,
            })
            .expect("Start at Login CheckmarkItem present when busy");
        assert!(item_busy.checked);
        assert!(!item_busy.enabled);
        (item_busy.activate)(&mut tray);
        assert!(
            rx.try_recv().is_err(),
            "busy Start at Login item must not emit duplicate commands"
        );

        // Localized across all 8 locales
        tray.autostart_busy = false;
        for &loc in Locale::all() {
            tray.locale = loc;
            let loc_menu = tray.menu();
            assert!(
                loc_menu.iter().any(|item| matches!(
                    item,
                    MenuItem::Checkmark(c) if c.label == loc.start_at_login() && c.checked
                )),
                "localized Start at Login checkmark missing for {loc:?}"
            );
        }
    }

    #[test]
    fn test_tray_forget_receiver_only_for_paired_devices_and_emits_command() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut tray = ThrowBeamTray::new(tx, Locale::En);
        let paired_tv = sample_device(
            "AA:BB:CC:DD:EE:01",
            "Living Room",
            "Living-Room.local",
            "AppleTV14,1",
        );
        let unpaired_tv = sample_device(
            "AA:BB:CC:DD:EE:02",
            "Guest Room",
            "Guest-Room.local",
            "AppleTV11,1",
        );
        tray.discovered_devices = vec![paired_tv.clone(), unpaired_tv];
        tray.paired_device_keys
            .insert(paired_tv.id.to_ascii_uppercase());

        let mut menu = tray.menu();
        let guest_sub = menu
            .iter()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label == "Guest Room" => Some(sub),
                _ => None,
            })
            .expect("Guest Room submenu");
        assert!(
            !guest_sub.submenu.iter().any(|item| matches!(
                item,
                MenuItem::Standard(s) if s.label == "Forget Receiver"
            )),
            "unpaired receiver must not expose Forget Receiver"
        );

        let living_sub = menu
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label == "Living Room" => Some(sub),
                _ => None,
            })
            .expect("Living Room submenu");
        let forget_item = living_sub
            .submenu
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::Standard(s) if s.label == "Forget Receiver" => Some(s),
                _ => None,
            })
            .expect("paired receiver must expose Forget Receiver");
        (forget_item.activate)(&mut tray);

        match rx.try_recv().expect("ForgetReceiver emitted") {
            TrayCommand::ForgetReceiver {
                device_id,
                endpoint_alias,
                device_name,
            } => {
                assert_eq!(device_id, paired_tv.id);
                assert_eq!(
                    endpoint_alias,
                    format!("{}:{}", paired_tv.ip, paired_tv.port)
                );
                assert_eq!(device_name, "Living Room");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Verify Forget Receiver is localized and AirPlay/Apple-free across all 8 locales
        for &loc in Locale::all() {
            tray.locale = loc;
            let loc_menu = tray.menu();
            let sub = loc_menu
                .iter()
                .find_map(|item| match item {
                    MenuItem::SubMenu(s) if s.label == "Living Room" => Some(s),
                    _ => None,
                })
                .expect("Living Room submenu");
            assert!(
                sub.submenu.iter().any(|item| matches!(
                    item,
                    MenuItem::Standard(s) if s.label == loc.forget_receiver()
                )),
                "localized Forget Receiver missing for {loc:?}"
            );
        }
    }

    #[tokio::test]
    #[ignore = "requires live xdg-dbus-proxy --filter --talk=org.kde.StatusNotifierWatcher on DBUS_SESSION_BUS_ADDRESS"]
    async fn test_live_xdg_dbus_proxy_tray_registration() {
        use std::collections::BTreeSet;
        use std::process::Command;
        use std::time::Duration;

        fn query_registered_sni_items() -> (String, BTreeSet<String>) {
            let output = Command::new("busctl")
                .args([
                    "--user",
                    "get-property",
                    "org.kde.StatusNotifierWatcher",
                    "/StatusNotifierWatcher",
                    "org.kde.StatusNotifierWatcher",
                    "RegisteredStatusNotifierItems",
                ])
                .output()
                .expect("busctl should execute");
            assert!(
                output.status.success(),
                "busctl failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let mut items = BTreeSet::new();
            let mut rest = raw.as_str();
            while let Some(start) = rest.find('"') {
                rest = &rest[start + 1..];
                if let Some(end) = rest.find('"') {
                    items.insert(rest[..end].to_string());
                    rest = &rest[end + 1..];
                } else {
                    break;
                }
            }
            (raw, items)
        }

        assert!(
            throwbeam_linux::is_status_notifier_watcher_available().await,
            "org.kde.StatusNotifierWatcher must be reachable through xdg-dbus-proxy"
        );

        // 1. Prove the bug: requesting a well-known StatusNotifierItem name fails under xdg-dbus-proxy.
        let (tx_fail, _rx_fail) = mpsc::unbounded_channel();
        let well_known_err = ThrowBeamTray::new(tx_fail, Locale::En)
            .spawn()
            .await
            .err()
            .expect("well-known RequestName must be denied by xdg-dbus-proxy");
        eprintln!(
            "[xdg-dbus-proxy proof] well-known RequestName rejected as expected: {well_known_err}"
        );

        let (before_raw, before_items) = query_registered_sni_items();
        eprintln!("[xdg-dbus-proxy proof] SNI items BEFORE: {before_raw}");

        // 2. Prove the fix: spawn_tray_service registers a unique bus name (`:1.<n>`) with StatusNotifierWatcher.
        let (tx_ok, _rx_ok) = mpsc::unbounded_channel();
        let handle = spawn_tray_service(tx_ok, Locale::En, false)
            .await
            .expect("spawn_tray_service must succeed through xdg-dbus-proxy");
        tokio::time::sleep(Duration::from_millis(200)).await;

        let (during_raw, during_items) = query_registered_sni_items();
        eprintln!("[xdg-dbus-proxy proof] SNI items DURING: {during_raw}");
        let added: Vec<String> = during_items.difference(&before_items).cloned().collect();
        eprintln!("[xdg-dbus-proxy proof] Newly registered SNI items: {added:?}");

        // Clean shutdown before assertions so we never leak a tray icon even if an assertion fails.
        // Ubuntu AppIndicator debounces indicator teardown by 500 ms after `NameOwnerChanged`.
        handle.shutdown().await;
        let (mut after_raw, mut after_items) = query_registered_sni_items();
        for _ in 0..20 {
            if added.iter().all(|name| !after_items.contains(name)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            (after_raw, after_items) = query_registered_sni_items();
        }
        eprintln!("[xdg-dbus-proxy proof] SNI items AFTER shutdown: {after_raw}");

        assert!(
            added.iter().any(|name| name.starts_with(":1.")),
            "expected a new unique bus name (:1.xxx) in RegisteredStatusNotifierItems, got added={added:?}"
        );
        for name in &added {
            assert!(
                !after_items.contains(name),
                "expected temporary SNI item {name} to unregister cleanly after shutdown"
            );
        }
    }
}
