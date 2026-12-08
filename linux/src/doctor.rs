// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Privacy-safe Linux host diagnostics and deterministic PII/secret scrubbing.
//!
//! Collects Wayland/D-Bus session health, PipeWire versions, DRM render nodes, VA-API,
//! OpenH264, and libx264 capabilities, Wi-Fi RSSI metrics, and persisted-state presence into a
//! [`DoctorReport`], scrubbing hostnames, usernames, home paths, private LAN IPs, MAC
//! addresses, `.local` mDNS names, and cryptographic secrets before display or export.

use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use throwbeam_core::{CaptureTargetMode, CredentialVault};

use crate::encoder::openh264::{probe_openh264_diagnostics, OpenH264Diagnostics};
use crate::encoder::vaapi::{probe_vaapi_diagnostics, VaApiDiagnostics};
use crate::encoder::{probe_x264_diagnostics, X264Diagnostics};
use crate::portal::PortalRestoreTokenStore;
use crate::WifiLinkMetrics;

/// Privacy-safe diagnostic report shared by `throwbeam-cli doctor [--bundle] [--json]`
/// and the `throwbeam-gui` Engine Inspector **Copy Doctor Bundle** button.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub crate_version: String,
    pub rustc_version: String,
    pub os_pretty_name: String,
    pub kernel_release: String,
    pub env_health: EnvHealthDiagnostics,
    pub pipewire: PipeWireDiagnostics,
    pub dri_render_nodes: Vec<String>,
    pub vaapi: VaApiDiagnostics,
    pub openh264: OpenH264Diagnostics,
    pub x264: X264Diagnostics,
    pub status_notifier_watcher_available: bool,
    pub wifi: WifiDiagnostics,
    pub state_presence: StatePresenceDiagnostics,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvHealthDiagnostics {
    pub xdg_session_type: String,
    pub wayland_display_set: bool,
    pub running_in_snap: bool,
    pub xdg_runtime_dir_valid: bool,
    pub dbus_session_bus_set: bool,
    pub dbus_session_bus_reachable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeWireDiagnostics {
    pub library_version: String,
    pub headers_version: String,
    pub daemon_socket_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiDiagnostics {
    pub has_wifi: bool,
    pub signal_dbm: i32,
    pub link_quality: i32,
    pub recommended_resolution: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatePresenceDiagnostics {
    pub credential_vault_present: bool,
    pub monitor_restore_token_present: bool,
    pub window_restore_token_present: bool,
    pub virtual_restore_token_present: bool,
}

/// Checks whether `org.kde.StatusNotifierWatcher` has an active owner on the session D-Bus
/// (e.g., Ubuntu AppIndicator / KDE Plasma). Returns `false` on vanilla GNOME without a tray
/// extension or when the session D-Bus is unreachable.
pub async fn is_status_notifier_watcher_available() -> bool {
    let Ok(conn) = ashpd::zbus::Connection::session().await else {
        return false;
    };
    let Ok(proxy) = ashpd::zbus::fdo::DBusProxy::new(&conn).await else {
        return false;
    };
    let Ok(name) = ashpd::zbus::names::BusName::try_from("org.kde.StatusNotifierWatcher") else {
        return false;
    };
    proxy.name_has_owner(name).await.unwrap_or(false)
}

async fn is_session_dbus_reachable() -> bool {
    ashpd::zbus::Connection::session().await.is_ok()
}

/// Collects a complete, privacy-safe [`DoctorReport`] for the current Linux host.
pub async fn collect_doctor_report() -> DoctorReport {
    let os_pretty_name = read_os_pretty_name();
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let rustc_version = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unavailable".to_string());

    let xdg_session_type = env::var("XDG_SESSION_TYPE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unset".to_string());
    let wayland_display_set = env::var("WAYLAND_DISPLAY")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let running_in_snap = env::var("SNAP").is_ok()
        || env::var("SNAP_NAME").is_ok()
        || env::var("XDG_RUNTIME_DIR")
            .map(|d| d.contains("snap."))
            .unwrap_or(false);

    let xdg_runtime_dir = env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let xdg_runtime_dir_valid =
        !xdg_runtime_dir.trim().is_empty() && Path::new(&xdg_runtime_dir).is_dir();
    let dbus_session_bus_set = env::var("DBUS_SESSION_BUS_ADDRESS")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let dbus_session_bus_reachable = is_session_dbus_reachable().await;
    let status_notifier_watcher_available = if dbus_session_bus_reachable {
        is_status_notifier_watcher_available().await
    } else {
        false
    };

    let pw_socket_present =
        !xdg_runtime_dir.is_empty() && Path::new(&xdg_runtime_dir).join("pipewire-0").exists();
    let pw_runtime_version = query_pipewire_library_version();
    let pipewire = PipeWireDiagnostics {
        library_version: pw_runtime_version,
        headers_version: format!(
            "{}.{}.{}",
            pipewire::sys::PW_MAJOR,
            pipewire::sys::PW_MINOR,
            pipewire::sys::PW_MICRO
        ),
        daemon_socket_present: pw_socket_present,
    };

    let mut dri_render_nodes = Vec::new();
    if let Ok(entries) = fs::read_dir("/dev/dri") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with("renderD") {
                    dri_render_nodes.push(format!("/dev/dri/{name}"));
                }
            }
        }
    }
    dri_render_nodes.sort();

    let vaapi = probe_vaapi_diagnostics();
    let openh264 = probe_openh264_diagnostics();
    let x264 = probe_x264_diagnostics();

    let wifi_raw = WifiLinkMetrics::read_from_proc();
    let wifi = WifiDiagnostics {
        has_wifi: wifi_raw.has_wifi,
        signal_dbm: wifi_raw.signal_dbm,
        link_quality: wifi_raw.link_quality,
        recommended_resolution: wifi_raw.recommended_initial_resolution().to_string(),
    };

    let cred_present = CredentialVault::default_path().exists();
    let monitor_tok =
        PortalRestoreTokenStore::for_mode(&CaptureTargetMode::PrimaryMonitor { connector: None })
            .is_some_and(|store| store.has_token());
    let window_tok = if let Some(window_store) =
        PortalRestoreTokenStore::for_mode(&CaptureTargetMode::SingleWindow {
            window_id: 0,
            app_id: None,
            title_hint: None,
            isolate_app_audio: false,
        }) {
        // SingleWindow never persists restore tokens; self-heal any legacy leftover file on disk.
        let _ = window_store.clear();
        window_store.has_token()
    } else {
        false
    };
    let virtual_tok =
        PortalRestoreTokenStore::for_mode(&CaptureTargetMode::VirtualExtendedDisplay {
            name: "v".to_string(),
            width: 1920,
            height: 1080,
            refresh_hz: 60,
        })
        .is_some_and(|store| store.has_token());

    DoctorReport {
        crate_version: env!("CARGO_PKG_VERSION").to_string(),
        rustc_version: scrub_sensitive_text(&rustc_version),
        os_pretty_name: scrub_sensitive_text(&os_pretty_name),
        kernel_release: scrub_sensitive_text(&kernel_release),
        env_health: EnvHealthDiagnostics {
            xdg_session_type: scrub_sensitive_text(&xdg_session_type),
            wayland_display_set,
            running_in_snap,
            xdg_runtime_dir_valid,
            dbus_session_bus_set,
            dbus_session_bus_reachable,
        },
        pipewire,
        dri_render_nodes,
        vaapi: VaApiDiagnostics {
            available: vaapi.available,
            render_node: vaapi.render_node,
            va_version: vaapi.va_version,
            driver_vendor: vaapi.driver_vendor.map(|v| scrub_sensitive_text(&v)),
            vpp_supported: vaapi.vpp_supported,
            h264_profiles: vaapi.h264_profiles,
            h264_entrypoints: vaapi.h264_entrypoints,
            rate_control_modes: vaapi.rate_control_modes,
            error: vaapi.error.map(|e| scrub_sensitive_text(&e)),
        },
        openh264,
        x264,
        status_notifier_watcher_available,
        wifi,
        state_presence: StatePresenceDiagnostics {
            credential_vault_present: cred_present,
            monitor_restore_token_present: monitor_tok,
            window_restore_token_present: window_tok,
            virtual_restore_token_present: virtual_tok,
        },
    }
}

impl DoctorReport {
    /// Renders a clean, copy-pasteable, privacy-redacted plain-text diagnostic bundle.
    pub fn render_bundle_text(&self) -> String {
        let mut out = String::new();
        out.push_str("=== ThrowBeam Diagnostic Report (Privacy-Redacted) ===\n");
        out.push_str(&format!("ThrowBeam Version : v{}\n", self.crate_version));
        out.push_str(&format!("Rust Toolchain    : {}\n", self.rustc_version));
        out.push_str(&format!("OS                : {}\n", self.os_pretty_name));
        out.push_str(&format!("Kernel            : {}\n", self.kernel_release));
        out.push_str("\n[Session & D-Bus Environment]\n");
        out.push_str(&format!(
            "  XDG_SESSION_TYPE      : {}\n",
            self.env_health.xdg_session_type
        ));
        out.push_str(&format!(
            "  WAYLAND_DISPLAY       : {}\n",
            if self.env_health.wayland_display_set {
                "set"
            } else {
                "unset"
            }
        ));
        out.push_str(&format!(
            "  Snap Environment      : {}\n",
            self.env_health.running_in_snap
        ));
        out.push_str(&format!(
            "  XDG_RUNTIME_DIR       : {}\n",
            if self.env_health.xdg_runtime_dir_valid {
                "valid"
            } else {
                "invalid/unset"
            }
        ));
        out.push_str(&format!(
            "  Session D-Bus         : set={}, reachable={}\n",
            self.env_health.dbus_session_bus_set, self.env_health.dbus_session_bus_reachable
        ));
        out.push_str(&format!(
            "  StatusNotifierWatcher : {}\n",
            if self.status_notifier_watcher_available {
                "available (tray mode)"
            } else {
                "absent (fallback window mode)"
            }
        ));

        out.push_str("\n[PipeWire]\n");
        out.push_str(&format!(
            "  libpipewire runtime   : {} (headers {})\n",
            self.pipewire.library_version, self.pipewire.headers_version
        ));
        out.push_str(&format!(
            "  pipewire-0 socket     : {}\n",
            if self.pipewire.daemon_socket_present {
                "present"
            } else {
                "absent"
            }
        ));

        out.push_str("\n[Video Encoders]\n");
        out.push_str(&format!(
            "  DRM Render Nodes      : {}\n",
            if self.dri_render_nodes.is_empty() {
                "none".to_string()
            } else {
                self.dri_render_nodes.join(", ")
            }
        ));
        out.push_str(&format!(
            "  VA-API Available      : {}\n",
            self.vaapi.available
        ));
        if let Some(node) = &self.vaapi.render_node {
            out.push_str(&format!("  VA-API Node           : {node}\n"));
        }
        if let Some(ver) = &self.vaapi.va_version {
            out.push_str(&format!("  VA-API Version        : {ver}\n"));
        }
        if let Some(vendor) = &self.vaapi.driver_vendor {
            out.push_str(&format!("  VA-API Driver         : {vendor}\n"));
        }
        out.push_str(&format!(
            "  VA-API VPP            : {}\n",
            self.vaapi.vpp_supported
        ));
        out.push_str(&format!(
            "  VA-API H.264 Profiles : {}\n",
            if self.vaapi.h264_profiles.is_empty() {
                "none".to_string()
            } else {
                self.vaapi.h264_profiles.join(", ")
            }
        ));
        out.push_str(&format!(
            "  VA-API Entrypoints    : {}\n",
            if self.vaapi.h264_entrypoints.is_empty() {
                "none".to_string()
            } else {
                self.vaapi.h264_entrypoints.join(", ")
            }
        ));
        out.push_str(&format!(
            "  VA-API Rate Control   : {}\n",
            if self.vaapi.rate_control_modes.is_empty() {
                "none".to_string()
            } else {
                self.vaapi.rate_control_modes.join(", ")
            }
        ));
        if let Some(err) = &self.vaapi.error {
            out.push_str(&format!("  VA-API Note           : {err}\n"));
        }
        out.push_str(&format!(
            "  OpenH264 Fallback     : {}{}\n",
            self.openh264.available,
            self.openh264
                .library_name
                .as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        ));
        let x264_detail = match (self.x264.library_name.as_deref(), self.x264.api_build) {
            (Some(lib), Some(build)) => format!(" ({lib}, build {build})"),
            (Some(lib), None) => format!(" ({lib})"),
            _ => String::new(),
        };
        out.push_str(&format!(
            "  libx264 Fallback      : {}{}\n",
            self.x264.available, x264_detail
        ));

        out.push_str("\n[Wireless & Persisted State]\n");
        if self.wifi.has_wifi {
            out.push_str(&format!(
                "  Wi-Fi Link            : RSSI={} dBm, quality={}/70 (recommended: {})\n",
                self.wifi.signal_dbm, self.wifi.link_quality, self.wifi.recommended_resolution
            ));
        } else {
            out.push_str("  Wi-Fi Link            : none/wired (recommended: 1080p)\n");
        }
        out.push_str(&format!(
            "  Credential Vault      : {}\n",
            if self.state_presence.credential_vault_present {
                "present (contents redacted)"
            } else {
                "absent"
            }
        ));
        out.push_str(&format!(
            "  Portal Restore Tokens : monitor={}, window={}, virtual={}\n",
            self.state_presence.monitor_restore_token_present,
            self.state_presence.window_restore_token_present,
            self.state_presence.virtual_restore_token_present
        ));

        scrub_sensitive_text(&out)
    }
}

fn query_pipewire_library_version() -> String {
    // SAFETY: `pw_get_library_version` returns either NULL or a static, NUL-terminated C string
    // owned by `libpipewire` for the lifetime of the process; we check for NULL before reading.
    unsafe {
        let ptr = pipewire::sys::pw_get_library_version();
        if ptr.is_null() {
            "unknown".to_string()
        } else {
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }
}

fn read_os_pretty_name() -> String {
    if let Ok(contents) = fs::read_to_string("/etc/os-release") {
        for line in contents.lines() {
            if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                return rest.trim().trim_matches('"').to_string();
            }
        }
    }
    "Linux".to_string()
}

/// Automatically scrubs PII, network identifiers, and secrets from diagnostic text:
/// - `$HOME`, `$USER`, and system hostname (`/etc/hostname`)
/// - Wi-Fi SSIDs & BSSIDs
/// - MAC addresses (`XX:XX:XX:XX:XX:XX`)
/// - Private IPv4 LAN addresses (`10.x`, `172.16-31.x`, `192.168.x`, `169.254.x`)
/// - IPv6 link-local (`fe80::*`) and ULA (`fc00::/7`, including `fd00::/8`)
/// - `.local` mDNS hostnames
/// - Wireless receiver `deviceID`, `pi`, and `psi` identifiers
/// - `portal_restore_token` values and `Ed25519` private/public hex keys
pub fn scrub_sensitive_text(input: &str) -> String {
    let home = env::var("HOME").ok();
    let user = env::var("USER").ok();
    let hostname = fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    scrub_sensitive_text_with_context(input, home.as_deref(), user.as_deref(), hostname.as_deref())
}

/// Deterministic context-injected redactor used by [`scrub_sensitive_text`] and unit tests.
///
/// Redacts the supplied `home`, `user`, and `hostname` along with RFC 1918/link-local IPv4
/// addresses (`10.x`, `172.16-31.x`, `192.168.x`, `169.254.x`), link-local/ULA IPv6 addresses,
/// MAC addresses, `.local` mDNS hostnames, and key/token fields while leaving safe diagnostics
/// such as `127.0.0.1` and video profiles intact.
///
/// # Examples
///
/// ```rust
/// use throwbeam_linux::scrub_sensitive_text_with_context;
///
/// let raw = "\
/// User alice on studio-host (/home/alice/.config/throwbeam)
/// Receiver studio-box.local at 192.168.1.42:7000 (MAC 02:AA:BB:CC:DD:EE)
/// Loopback probe: 127.0.0.1:7000";
///
/// let scrubbed = scrub_sensitive_text_with_context(
///     raw,
///     Some("/home/alice"),
///     Some("alice"),
///     Some("studio-host"),
/// );
///
/// assert!(!scrubbed.contains("/home/alice"));
/// assert!(!scrubbed.contains("alice"));
/// assert!(!scrubbed.contains("studio-host"));
/// assert!(!scrubbed.contains("studio-box.local"));
/// assert!(!scrubbed.contains("192.168.1.42"));
/// assert!(!scrubbed.contains("02:AA:BB:CC:DD:EE"));
/// assert!(scrubbed.contains("<REDACTED_HOME>"));
/// assert!(scrubbed.contains("<REDACTED_USER>"));
/// assert!(scrubbed.contains("<REDACTED_HOST>"));
/// assert!(scrubbed.contains("<REDACTED_MDNS_HOST>"));
/// assert!(scrubbed.contains("<REDACTED_LAN_IP>"));
/// assert!(scrubbed.contains("<REDACTED_MAC>"));
/// assert!(scrubbed.contains("127.0.0.1:7000"));
/// ```
pub fn scrub_sensitive_text_with_context(
    input: &str,
    home: Option<&str>,
    user: Option<&str>,
    hostname: Option<&str>,
) -> String {
    let mut text = input.to_string();

    // 1. Replace exact $HOME path first (longest match before $USER)
    if let Some(h) = home.map(str::trim).filter(|s| s.len() >= 2) {
        text = text.replace(h, "<REDACTED_HOME>");
    }

    // 2. Redact sensitive key=value / JSON fields line by line
    let sensitive_keys = [
        ("portal_restore_token", "<REDACTED_PORTAL_TOKEN>"),
        ("restore_token", "<REDACTED_PORTAL_TOKEN>"),
        ("client_ltsk_hex", "<REDACTED_ED25519_KEY>"),
        ("client_ltpk_hex", "<REDACTED_ED25519_KEY>"),
        ("device_ltpk_hex", "<REDACTED_ED25519_KEY>"),
        ("ed25519_private_key", "<REDACTED_ED25519_KEY>"),
        ("ed25519_key", "<REDACTED_ED25519_KEY>"),
        ("deviceID", "<REDACTED_DEVICE_ID>"),
        ("deviceid", "<REDACTED_DEVICE_ID>"),
        ("device_id", "<REDACTED_DEVICE_ID>"),
        ("bssid", "<REDACTED_BSSID>"),
        ("BSSID", "<REDACTED_BSSID>"),
        ("ssid", "<REDACTED_SSID>"),
        ("SSID", "<REDACTED_SSID>"),
        ("essid", "<REDACTED_SSID>"),
        ("ESSID", "<REDACTED_SSID>"),
        ("psi", "<REDACTED_RECEIVER_PSI>"),
        ("pi", "<REDACTED_RECEIVER_PI>"),
    ];

    for (key, placeholder) in sensitive_keys {
        text = redact_key_value_field(&text, key, placeholder);
    }

    // 3. Token-level scrubbing for MACs, private IPv4s, IPv6 link-local/ULA, .local mDNS hostnames,
    //    standalone 64-hex-char Ed25519 keys, and $USER / hostname identifiers
    let mut out = String::with_capacity(text.len());
    for (line_idx, line) in text.split('\n').enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        out.push_str(&scrub_line_tokens(line, user, hostname));
    }

    out
}

fn redact_key_value_field(input: &str, key: &str, replacement: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let key_bytes = key.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let matches_key = i + key_bytes.len() <= bytes.len()
            && &bytes[i..i + key_bytes.len()] == key_bytes
            && (i == 0 || !is_ident_char(bytes[i - 1]));

        if matches_key {
            let mut j = i + key_bytes.len();
            // Optional closing quote in JSON `"key": "val"`
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
            }
            // Skip spaces before separator
            let mut sep = j;
            while sep < bytes.len() && bytes[sep] == b' ' {
                sep += 1;
            }
            if sep < bytes.len() && (bytes[sep] == b'=' || bytes[sep] == b':') {
                sep += 1;
                while sep < bytes.len() && bytes[sep] == b' ' {
                    sep += 1;
                }
                result.push_str(&input[i..sep]);
                if sep < bytes.len() && bytes[sep] == b'"' {
                    result.push('"');
                    result.push_str(replacement);
                    // Skip until closing quote or end of line
                    let mut k = sep + 1;
                    while k < bytes.len() && bytes[k] != b'"' && bytes[k] != b'\n' {
                        k += 1;
                    }
                    if k < bytes.len() && bytes[k] == b'"' {
                        result.push('"');
                        k += 1;
                    }
                    i = k;
                    continue;
                } else {
                    result.push_str(replacement);
                    let mut k = sep;
                    while k < bytes.len()
                        && !bytes[k].is_ascii_whitespace()
                        && bytes[k] != b','
                        && bytes[k] != b';'
                        && bytes[k] != b')'
                        && bytes[k] != b']'
                        && bytes[k] != b'}'
                    {
                        k += 1;
                    }
                    i = k;
                    continue;
                }
            }
        }

        // Advance one UTF-8 character safely
        if let Some(ch) = input[i..].chars().next() {
            result.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    result
}

fn scrub_line_tokens(line: &str, user: Option<&str>, hostname: Option<&str>) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.char_indices().peekable();

    while let Some(&(start, ch)) = chars.peek() {
        if is_token_delim(ch) {
            out.push(ch);
            chars.next();
            continue;
        }
        let mut end = start;
        while let Some(&(idx, c)) = chars.peek() {
            if is_token_delim(c) {
                break;
            }
            end = idx + c.len_utf8();
            chars.next();
        }
        let token = &line[start..end];
        out.push_str(&scrub_single_token(token, user, hostname));
    }
    out
}

fn scrub_single_token(token: &str, user: Option<&str>, hostname: Option<&str>) -> String {
    // Preserve our own placeholders
    if token.starts_with("<REDACTED_") && token.ends_with('>') {
        return token.to_string();
    }

    // Separate leading/trailing punctuation (`"`, `'`, `,`, `;`, `(`, `)`, `[`, `]`, `<`, `>`)
    let lead_len = token
        .bytes()
        .take_while(|b| matches!(b, b'"' | b'\'' | b'(' | b'[' | b'{' | b'<'))
        .count();
    let tail_len = token[lead_len..]
        .bytes()
        .rev()
        .take_while(|b| matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>'))
        .count();

    let lead = &token[..lead_len];
    let core_end = token.len().saturating_sub(tail_len);
    let core = &token[lead_len..core_end];
    let tail = &token[core_end..];

    let replaced = if is_mac_address(core) {
        "<REDACTED_MAC>".to_string()
    } else if is_private_ipv4_or_hostport(core) {
        "<REDACTED_LAN_IP>".to_string()
    } else if is_ipv6_link_local_or_ula(core) {
        "<REDACTED_IPV6_LOCAL>".to_string()
    } else if is_mdns_local_hostname(core) {
        "<REDACTED_MDNS_HOST>".to_string()
    } else if is_hex_secret_64(core) {
        "<REDACTED_HEX_KEY>".to_string()
    } else {
        let mut s = core.to_string();
        if let Some(u) = user.map(str::trim).filter(|u| u.len() >= 2) {
            s = replace_identifier_token(&s, u, "<REDACTED_USER>");
        }
        if let Some(h) = hostname.map(str::trim).filter(|h| h.len() >= 2) {
            s = replace_identifier_token(&s, h, "<REDACTED_HOST>");
        }
        s
    };

    format!("{lead}{replaced}{tail}")
}

fn replace_identifier_token(core: &str, needle: &str, replacement: &str) -> String {
    if core == needle {
        return replacement.to_string();
    }
    // Also catch `/home/<user>/...` or `<user>@<host>`
    if core.contains(needle) {
        let mut out = String::with_capacity(core.len());
        let bytes = core.as_bytes();
        let nb = needle.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if i + nb.len() <= bytes.len() && &bytes[i..i + nb.len()] == nb {
                let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                let right_ok =
                    i + nb.len() == bytes.len() || !bytes[i + nb.len()].is_ascii_alphanumeric();
                if left_ok && right_ok {
                    out.push_str(replacement);
                    i += nb.len();
                    continue;
                }
            }
            if let Some(ch) = core[i..].chars().next() {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        return out;
    }
    core.to_string()
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_token_delim(c: char) -> bool {
    c.is_ascii_whitespace() || c == '='
}

fn is_mac_address(s: &str) -> bool {
    if s.len() != 17 {
        return false;
    }
    let sep = s.as_bytes()[2];
    if sep != b':' && sep != b'-' {
        return false;
    }
    let mut parts = s.split(sep as char);
    let mut count = 0;
    for part in &mut parts {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        count += 1;
    }
    count == 6
}

fn is_private_ipv4_or_hostport(s: &str) -> bool {
    let ip_part = match s.split_once(':') {
        Some((ip, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => ip,
        _ => s,
    };
    let Ok(ip) = ip_part.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let [a, b, _, _] = ip.octets();
    a == 10
        || (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 169 && b == 254)
}

fn is_ipv6_link_local_or_ula(s: &str) -> bool {
    // Strip optional zone ID (`%wlan0`) and trailing `:port` when bracketed (brackets stripped earlier)
    let without_zone = s.split('%').next().unwrap_or(s);
    if !without_zone.contains(':') {
        return false;
    }
    // Check standard IPv6 parsing first
    if let Ok(ip) = without_zone.parse::<std::net::Ipv6Addr>() {
        let seg0 = ip.segments()[0];
        let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
        let is_ula = (seg0 & 0xFE00) == 0xFC00; // covers fc00::/7 including fd00::/8
        return is_link_local || is_ula;
    }
    // Also catch bracketless prefix strings like `fe80::1:2:3` or `fd12:3456::1`
    let lower = without_zone.to_ascii_lowercase();
    (lower.starts_with("fe80:") || lower.starts_with("fd") || lower.starts_with("fc"))
        && lower.contains("::")
        && lower
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
}

fn is_mdns_local_hostname(s: &str) -> bool {
    let trimmed = s.trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    if let Some(prefix) = lower.strip_suffix(".local") {
        return !prefix.is_empty()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    }
    false
}

fn is_hex_secret_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrub_sensitive_text_redacts_all_pii_and_network_identifiers() {
        let sample = "\
User: alice on test-host (home=/home/alice/.config/throwbeam/credentials.json)
LAN Receiver: Living-Room.local at 192.168.1.50:7000 and 10.0.4.12 and 172.16.8.4
IPv6: fe80::1a2b:3c4d:5e6f:7a8b%wlp2s0 and fd12:3456:789a::42
MAC: AA:BB:CC:DD:EE:01
Wi-Fi: SSID=\"MyHomeWiFi\" BSSID=AA:BB:CC:DD:EE:FF
Receiver: deviceID=AA:BB:CC:DD:EE:01 pi=11111111-2222-3333-4444-555555555555 psi=00000000-1111-2222-3333-444444444444
Token: portal_restore_token=rest-tok-super-secret-999
Key: \"client_ltsk_hex\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"
RawHex: fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
Safe: 127.0.0.1:7000 and 1920x1080@60 VAEntrypointEncSliceLP";

        let scrubbed = scrub_sensitive_text_with_context(
            sample,
            Some("/home/alice"),
            Some("alice"),
            Some("test-host"),
        );

        // Must NOT leak any sensitive strings
        for forbidden in [
            "alice",
            "/home/alice",
            "test-host",
            "Living-Room.local",
            "192.168.1.50",
            "10.0.4.12",
            "172.16.8.4",
            "fe80::1a2b",
            "fd12:3456",
            "AA:BB:CC:DD:EE:01",
            "MyHomeWiFi",
            "AA:BB:CC:DD:EE:FF",
            "11111111-2222-3333-4444-555555555555",
            "00000000-1111-2222-3333-444444444444",
            "rest-tok-super-secret-999",
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
        ] {
            assert!(
                !scrubbed.contains(forbidden),
                "scrubbed output leaked '{forbidden}':\n{scrubbed}"
            );
        }

        // Must preserve safe diagnostics
        assert!(scrubbed.contains("127.0.0.1:7000"));
        assert!(scrubbed.contains("1920x1080@60"));
        assert!(scrubbed.contains("VAEntrypointEncSliceLP"));
        assert!(scrubbed.contains("<REDACTED_HOME>"));
        assert!(scrubbed.contains("<REDACTED_LAN_IP>"));
        assert!(scrubbed.contains("<REDACTED_IPV6_LOCAL>"));
        assert!(scrubbed.contains("<REDACTED_MDNS_HOST>"));
        assert!(scrubbed.contains("<REDACTED_RECEIVER_PI>"));
        assert!(scrubbed.contains("<REDACTED_RECEIVER_PSI>"));
        assert!(scrubbed.contains("<REDACTED_PORTAL_TOKEN>"));
        assert!(scrubbed.contains("<REDACTED_ED25519_KEY>"));
    }

    #[tokio::test]
    async fn test_collect_doctor_report_and_render_bundle() {
        let report = collect_doctor_report().await;
        assert_eq!(report.crate_version, env!("CARGO_PKG_VERSION"));
        let bundle = report.render_bundle_text();
        assert!(bundle.contains("ThrowBeam Diagnostic Report"));
        assert!(bundle.contains("ThrowBeam Version : v"));
        assert!(!bundle.to_ascii_lowercase().contains("airplay"));
        assert!(bundle.contains("VA-API Available"));
        assert!(bundle.contains("OpenH264 Fallback"));
        assert!(bundle.contains("libx264 Fallback"));
        assert!(bundle.contains("PipeWire"));
    }
}
