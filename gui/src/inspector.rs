// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

use std::borrow::Cow;
use std::sync::OnceLock;

use iced::theme::Palette;
use iced::widget::{
    button, column, container, row, rule, scrollable, slider, svg, text, text_input, Space,
};
use iced::{Alignment, Background, Border, Color, Element, Length, Shadow, Theme};
use throwbeam_core::airplay2::{TimingFallbackReason, TimingProtocol};
use throwbeam_core::{
    CongestionLevel, DiscoveredDevice, DiscoverySource, RealtimeAudioFormat, SessionAuthMode,
    StreamQualityPreset, TimingMode,
};
use throwbeam_linux::LinuxCodecBackend;

use crate::engine::{InspectorSnapshot, SessionPhase, StatusNotice};
use crate::i18n::Locale;
use crate::tray::{friendly_device_name, CaptureModeChoice, DiscoveryState};

// ============================================================================
// ThrowBeam Studio Dark Palette & Deterministic `iced_tiny_skia` Styles
// ============================================================================
//
// NOTE (`iced_tiny_skia` 0.14 software rasterizer invariants):
// 1. `iced_tiny_skia::Engine::draw_quad` blits `Shadow` pixmaps with `clip_mask = None`.
//    During 4 Hz `InspectorTick` partial-damage redraws (or button hover damage), any
//    intersecting container with `shadow.color.a > 0.0` overdraws its unclipped shadow
//    onto surrounding pixels. Every style MUST keep `shadow: Shadow::default()`
//    (`a == 0.0`, `blur_radius == 0.0`).
// 2. Every surface and border color uses pre-composited opaque `Color::from_rgb` (`a == 1.0`)
//    with `radius == 0.0` or `radius > border.width / 2.0` so `iced_tiny_skia` always takes
//    its fast, `clip_mask`-accurate `SolidColor` + `is_simple_border` code path.

pub const AP_BG_BACKDROP: Color = Color::from_rgb(0.078, 0.094, 0.125); // #141820
pub const AP_SHEET_GLASS: Color = Color::from_rgb(0.141, 0.169, 0.216); // #242B37
pub const AP_SHEET_BORDER: Color = Color::from_rgb(0.243, 0.282, 0.349); // #3E4859
pub const AP_TROUGH_DARK: Color = Color::from_rgb(0.106, 0.129, 0.173); // #1B212C
pub const AP_PILL_IDLE: Color = Color::from_rgb(0.196, 0.231, 0.290); // #323B4A
pub const AP_PILL_HOVER: Color = Color::from_rgb(0.235, 0.278, 0.349); // #3C4759
pub const AP_PILL_PRESSED: Color = Color::from_rgb(0.165, 0.196, 0.251); // #2A3240
pub const AP_PILL_BORDER: Color = Color::from_rgb(0.275, 0.3176, 0.392); // #465164
pub const AP_PILL_SELECTED: Color = Color::from_rgb(0.933, 0.949, 0.973); // #EEF2F8
pub const AP_PILL_SELECTED_HOVER: Color = Color::from_rgb(0.886, 0.910, 0.949); // #E2E8F2
pub const AP_PILL_SELECTED_PRESSED: Color = Color::from_rgb(0.835, 0.871, 0.925); // #D5DEEC
pub const AP_FLOATING_TEAL: Color = Color::from_rgb(0.114, 0.294, 0.345); // #1D4B58
pub const AP_FLOATING_TEAL_HOVER: Color = Color::from_rgb(0.137, 0.341, 0.400); // #235766
pub const AP_FLOATING_TEAL_BORDER: Color = Color::from_rgb(0.216, 0.439, 0.502); // #377080
pub const AP_FLOATING_IDLE: Color = Color::from_rgb(0.125, 0.153, 0.204); // #202734
pub const AP_FLOATING_IDLE_HOVER: Color = Color::from_rgb(0.153, 0.188, 0.251); // #273040
pub const AP_FLOATING_IDLE_BORDER: Color = Color::from_rgb(0.212, 0.251, 0.322); // #364052
pub const AP_BOTTOM_PILL: Color = Color::from_rgb(0.169, 0.212, 0.282); // #2B3648
pub const AP_BOTTOM_PILL_HOVER: Color = Color::from_rgb(0.208, 0.259, 0.341); // #354257
pub const AP_BOTTOM_PILL_BORDER: Color = Color::from_rgb(0.290, 0.357, 0.459); // #4A5B75
pub const AP_TRACK_UNFILLED: Color = Color::from_rgb(0.275, 0.314, 0.388); // #465063
pub const AP_BLUE: Color = Color::from_rgb(0.039, 0.518, 1.000); // #0A84FF
pub const AP_BLUE_HOVER: Color = Color::from_rgb(0.200, 0.600, 1.000); // #3399FF
pub const AP_BLUE_PRESSED: Color = Color::from_rgb(0.024, 0.420, 0.839); // #066BD6
pub const AP_GREEN: Color = Color::from_rgb(0.188, 0.820, 0.345); // #30D158
pub const AP_ORANGE: Color = Color::from_rgb(1.000, 0.624, 0.039); // #FF9F0A
pub const AP_RED: Color = Color::from_rgb(1.000, 0.271, 0.227); // #FF453A
pub const AP_TEXT_PRIMARY: Color = Color::from_rgb(0.961, 0.969, 0.980); // #F5F7FA
pub const AP_TEXT_SECONDARY: Color = Color::from_rgb(0.608, 0.647, 0.718); // #9BA5B7
pub const AP_TEXT_TEAL_SUB: Color = Color::from_rgb(0.722, 0.863, 0.902); // #B8DCE6
pub const AP_INK_DARK: Color = Color::from_rgb(0.067, 0.082, 0.110); // #11151C
pub const AP_INK_SUBTLE: Color = Color::from_rgb(0.290, 0.333, 0.408); // #4A5568

/// Deterministically blends two colors into an opaque (`a == 1.0`) RGB color.
#[inline]
pub const fn mix_rgb(base: Color, accent: Color, t: f32) -> Color {
    let clamped = if t < 0.0 {
        0.0
    } else if t > 1.0 {
        1.0
    } else {
        t
    };
    Color::from_rgb(
        base.r + (accent.r - base.r) * clamped,
        base.g + (accent.g - base.g) * clamped,
        base.b + (accent.b - base.b) * clamped,
    )
}

// ============================================================================
// Embedded ThrowBeam Vector Iconography (Zero External Assets)
// ============================================================================

const THROWBEAM_ARTWORK_LIVE_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none">
  <defs>
    <linearGradient id="bg-live" x1="16" y1="8" x2="114" y2="120" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#1A2D50"/>
      <stop offset="100%" stop-color="#0E1A30"/>
    </linearGradient>
    <linearGradient id="beam-live-lower" x1="36" y1="88" x2="92" y2="42" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#0A84FF"/>
      <stop offset="100%" stop-color="#1E9EFF"/>
    </linearGradient>
    <linearGradient id="beam-live-upper" x1="36" y1="88" x2="92" y2="40" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#2BB5FF"/>
      <stop offset="100%" stop-color="#5EE2FF"/>
    </linearGradient>
  </defs>
  <rect x="6" y="6" width="116" height="116" rx="28" fill="url(#bg-live)" stroke="#2B4C82" stroke-width="2.5"/>
  <circle cx="27.91" cy="95.49" r="7.5" fill="#38BDF8"/>
  <path d="M88.75 42.90L89.14 43.36A5.50 5.50 0 0 1 90.75 47.25V62.00Q90.75 66.00 87.11 67.65L43.73 87.32A4.20 4.20 0 0 1 38.80 86.22L38.41 85.77Z" fill="url(#beam-live-lower)"/>
  <path d="M38.80 86.22A4.20 4.20 0 0 1 38.11 81.91L52.99 45.45Q54.50 41.75 58.50 41.75H85.25A5.50 5.50 0 0 1 89.14 43.36L38.80 86.22Z" fill="url(#beam-live-upper)"/>
  <path d="M29.5 65.5V41.5A11.5 11.5 0 0 1 41.0 30.0H91.0A11.5 11.5 0 0 1 102.5 41.5V74.0A11.5 11.5 0 0 1 91.0 85.5H76.5" stroke="#FFFFFF" stroke-width="10.5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"##;

const REFRESH_ICON_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none">
  <path d="M15.8 7.6A6.2 6.2 0 1 0 16.2 11.4" stroke="#DCE3EE" stroke-width="1.8" stroke-linecap="round"/>
  <path d="M16.2 4.2V7.8H12.6" stroke="#DCE3EE" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"##;

const SPEAKER_LOW_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none">
  <path d="M4.2 7.6H7.2L11.6 4.1C12.1 3.7 12.8 4.1 12.8 4.7V15.3C12.8 15.9 12.1 16.3 11.6 15.9L7.2 12.4H4.2C3.5 12.4 3.0 11.9 3.0 11.2V8.8C3.0 8.1 3.5 7.6 4.2 7.6Z" fill="#9BA5B7"/>
</svg>"##;

const SPEAKER_MUTED_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none">
  <path d="M3.8 7.6H6.6L10.8 4.2C11.3 3.8 12.0 4.2 12.0 4.8V15.2C12.0 15.8 11.3 16.2 10.8 15.8L6.6 12.4H3.8C3.1 12.4 2.6 11.9 2.6 11.2V8.8C2.6 8.1 3.1 7.6 3.8 7.6Z" fill="#9BA5B7"/>
  <path d="M14.4 7.8L18.0 12.2M18.0 7.8L14.4 12.2" stroke="#FF453A" stroke-width="1.8" stroke-linecap="round"/>
</svg>"##;

const SPEAKER_HIGH_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none">
  <path d="M2.8 7.6H5.6L9.7 4.1C10.2 3.7 10.9 4.1 10.9 4.7V15.3C10.9 15.9 10.2 16.3 9.7 15.9L5.6 12.4H2.8C2.1 12.4 1.6 11.9 1.6 11.2V8.8C1.6 8.1 2.1 7.6 2.8 7.6Z" fill="#9BA5B7"/>
  <path d="M13.5 7.3C14.7 8.7 14.7 11.3 13.5 12.7" stroke="#9BA5B7" stroke-width="1.65" stroke-linecap="round"/>
  <path d="M16.0 5.1C18.1 7.7 18.1 12.3 16.0 14.9" stroke="#9BA5B7" stroke-width="1.65" stroke-linecap="round"/>
</svg>"##;

const MOVE_TO_COMPUTER_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
  <path d="M9.5 6.5H17.5C18.88 6.5 20 7.62 20 9V15.5C20 16.88 18.88 18 17.5 18H9.5" stroke="#F5F7FA" stroke-width="1.8" stroke-linecap="round"/>
  <path d="M3.5 12H13.2M13.2 12L10.3 9.1M13.2 12L10.3 14.9" stroke="#F5F7FA" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M8.5 20H18.5" stroke="#9BA5B7" stroke-width="1.7" stroke-linecap="round"/>
</svg>"##;

const DISPLAY_IDLE_SVG: &[u8] =
    br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
  <rect x="2.5" y="4.2" width="19" height="12.6" rx="2.8" fill="#F5F7FA"/>
  <rect x="4.6" y="6.3" width="14.8" height="8.4" rx="1.1" fill="#2A3342"/>
  <path d="M12 16.8V19.8M8.2 19.8H15.8" stroke="#F5F7FA" stroke-width="1.9" stroke-linecap="round"/>
</svg>"##;

const DISPLAY_SELECTED_SVG: &[u8] =
    br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
  <rect x="2.5" y="4.2" width="19" height="12.6" rx="2.8" fill="#181F2B"/>
  <rect x="4.6" y="6.3" width="14.8" height="8.4" rx="1.1" fill="#324156"/>
  <path d="M12 16.8V19.8M8.2 19.8H15.8" stroke="#181F2B" stroke-width="1.9" stroke-linecap="round"/>
</svg>"##;

const SPEAKER_IDLE_SVG: &[u8] =
    br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
  <rect x="5.5" y="2.8" width="13" height="18.4" rx="2.6" stroke="#F5F7FA" stroke-width="1.8"/>
  <circle cx="12" cy="7.5" r="1.4" fill="#F5F7FA"/>
  <circle cx="12" cy="14.6" r="3.4" stroke="#F5F7FA" stroke-width="1.7"/>
  <circle cx="12" cy="14.6" r="1.1" fill="#F5F7FA"/>
</svg>"##;

const SPEAKER_SELECTED_SVG: &[u8] =
    br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
  <rect x="5.5" y="2.8" width="13" height="18.4" rx="2.6" fill="#181F2B"/>
  <circle cx="12" cy="7.5" r="1.4" fill="#EEF2F8"/>
  <circle cx="12" cy="14.6" r="3.4" stroke="#EEF2F8" stroke-width="1.6"/>
  <circle cx="12" cy="14.6" r="1.1" fill="#EEF2F8"/>
</svg>"##;

const SMART_TV_IDLE_SVG: &[u8] =
    br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
  <rect x="2.5" y="4.5" width="19" height="13" rx="2.8" stroke="#F5F7FA" stroke-width="1.9"/>
  <path d="M8.5 20.2H15.5M12 17.6V20.2" stroke="#F5F7FA" stroke-width="1.8" stroke-linecap="round"/>
</svg>"##;

const SMART_TV_SELECTED_SVG: &[u8] =
    br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none">
  <rect x="2.5" y="4.5" width="19" height="13" rx="2.8" fill="#181F2B"/>
  <path d="M8.5 20.2H15.5M12 17.6V20.2" stroke="#181F2B" stroke-width="1.9" stroke-linecap="round"/>
</svg>"##;

const CHECKMARK_CIRCLE_DARK_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 22 22" fill="none">
  <circle cx="11" cy="11" r="9.5" fill="#121722"/>
  <path d="M7.3 11.3L9.9 13.9L15.0 8.5" stroke="#FFFFFF" stroke-width="2.0" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"##;

const FLOATING_WAVE_LIVE_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" fill="none">
  <rect x="1" y="1" width="34" height="34" rx="9" fill="#153A45" stroke="#438699" stroke-width="1.1"/>
  <path d="M10 21V15M14 24V12M18 26V10M22 23V13M26 20V16" stroke="#8CE8FF" stroke-width="2.2" stroke-linecap="round"/>
</svg>"##;

const FLOATING_WAVE_IDLE_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 36 36" fill="none">
  <rect x="1" y="1" width="34" height="34" rx="9" fill="#2A3344" stroke="#455168" stroke-width="1.1"/>
  <rect x="8.5" y="10.5" width="19" height="12" rx="2.4" stroke="#DCE3EE" stroke-width="1.8"/>
  <path d="M13.5 25.5H22.5" stroke="#9BA5B7" stroke-width="1.8" stroke-linecap="round"/>
</svg>"##;

const ALL_DISPLAYS_ICON_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none">
  <path d="M11.5 14.5H4.2C3.1 14.5 2.2 13.6 2.2 12.5V6.2C2.2 5.1 3.1 4.2 4.2 4.2H13.8C14.9 4.2 15.8 5.1 15.8 6.2V7.8" stroke="#F5F7FA" stroke-width="1.6" stroke-linecap="round"/>
  <rect x="12.2" y="9.2" width="5.6" height="7.4" rx="1.8" fill="#F5F7FA"/>
  <circle cx="15.0" cy="14.1" r="1.1" fill="#2B3648"/>
</svg>"##;

const NOW_PLAYING_NOTE_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18" fill="none">
  <path d="M7.5 13.2V4.6L14.5 3.2V11.8" stroke="#8CE8FF" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="5.5" cy="13.5" r="2.1" fill="#8CE8FF"/>
  <circle cx="12.5" cy="12.1" r="2.1" fill="#8CE8FF"/>
</svg>"##;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceIconKind {
    Display,
    Speaker,
    SmartTv,
}

/// Classifies a discovered receiver's hardware model into a generic display or speaker glyph family.
pub fn classify_device_icon(model: &str) -> DeviceIconKind {
    let lower = model.trim().to_ascii_lowercase();
    if lower.contains("audioaccessory") || lower.contains("homepod") || lower.contains("speaker") {
        DeviceIconKind::Speaker
    } else if lower.contains("appletv") || lower.is_empty() {
        DeviceIconKind::Display
    } else {
        DeviceIconKind::SmartTv
    }
}

/// Classifies a [`DiscoveredDevice`] into a display, speaker, or smart TV icon family,
/// always returning [`DeviceIconKind::Speaker`] for audio-only speakers regardless of model name.
pub fn classify_device_icon_for(dev: &DiscoveredDevice) -> DeviceIconKind {
    if dev.is_audio_only() {
        DeviceIconKind::Speaker
    } else {
        classify_device_icon(&dev.model)
    }
}

fn artwork_handle() -> svg::Handle {
    static LIVE: OnceLock<svg::Handle> = OnceLock::new();
    LIVE.get_or_init(|| svg::Handle::from_memory(THROWBEAM_ARTWORK_LIVE_SVG))
        .clone()
}

fn refresh_icon_handle() -> svg::Handle {
    static H: OnceLock<svg::Handle> = OnceLock::new();
    H.get_or_init(|| svg::Handle::from_memory(REFRESH_ICON_SVG))
        .clone()
}

fn speaker_low_handle(muted: bool) -> svg::Handle {
    static LOW: OnceLock<svg::Handle> = OnceLock::new();
    static MUTED: OnceLock<svg::Handle> = OnceLock::new();
    if muted {
        MUTED
            .get_or_init(|| svg::Handle::from_memory(SPEAKER_MUTED_SVG))
            .clone()
    } else {
        LOW.get_or_init(|| svg::Handle::from_memory(SPEAKER_LOW_SVG))
            .clone()
    }
}

fn speaker_high_handle() -> svg::Handle {
    static H: OnceLock<svg::Handle> = OnceLock::new();
    H.get_or_init(|| svg::Handle::from_memory(SPEAKER_HIGH_SVG))
        .clone()
}

fn move_to_computer_handle() -> svg::Handle {
    static H: OnceLock<svg::Handle> = OnceLock::new();
    H.get_or_init(|| svg::Handle::from_memory(MOVE_TO_COMPUTER_SVG))
        .clone()
}

fn device_icon_handle(kind: DeviceIconKind, selected: bool) -> svg::Handle {
    static DISP_IDLE: OnceLock<svg::Handle> = OnceLock::new();
    static DISP_SEL: OnceLock<svg::Handle> = OnceLock::new();
    static SPK_IDLE: OnceLock<svg::Handle> = OnceLock::new();
    static SPK_SEL: OnceLock<svg::Handle> = OnceLock::new();
    static TV_IDLE: OnceLock<svg::Handle> = OnceLock::new();
    static TV_SEL: OnceLock<svg::Handle> = OnceLock::new();

    match (kind, selected) {
        (DeviceIconKind::Display, false) => DISP_IDLE
            .get_or_init(|| svg::Handle::from_memory(DISPLAY_IDLE_SVG))
            .clone(),
        (DeviceIconKind::Display, true) => DISP_SEL
            .get_or_init(|| svg::Handle::from_memory(DISPLAY_SELECTED_SVG))
            .clone(),
        (DeviceIconKind::Speaker, false) => SPK_IDLE
            .get_or_init(|| svg::Handle::from_memory(SPEAKER_IDLE_SVG))
            .clone(),
        (DeviceIconKind::Speaker, true) => SPK_SEL
            .get_or_init(|| svg::Handle::from_memory(SPEAKER_SELECTED_SVG))
            .clone(),
        (DeviceIconKind::SmartTv, false) => TV_IDLE
            .get_or_init(|| svg::Handle::from_memory(SMART_TV_IDLE_SVG))
            .clone(),
        (DeviceIconKind::SmartTv, true) => TV_SEL
            .get_or_init(|| svg::Handle::from_memory(SMART_TV_SELECTED_SVG))
            .clone(),
    }
}

fn checkmark_circle_handle() -> svg::Handle {
    static H: OnceLock<svg::Handle> = OnceLock::new();
    H.get_or_init(|| svg::Handle::from_memory(CHECKMARK_CIRCLE_DARK_SVG))
        .clone()
}

fn floating_wave_handle(is_streaming: bool) -> svg::Handle {
    static LIVE: OnceLock<svg::Handle> = OnceLock::new();
    static IDLE: OnceLock<svg::Handle> = OnceLock::new();
    if is_streaming {
        LIVE.get_or_init(|| svg::Handle::from_memory(FLOATING_WAVE_LIVE_SVG))
            .clone()
    } else {
        IDLE.get_or_init(|| svg::Handle::from_memory(FLOATING_WAVE_IDLE_SVG))
            .clone()
    }
}

fn all_displays_icon_handle() -> svg::Handle {
    static H: OnceLock<svg::Handle> = OnceLock::new();
    H.get_or_init(|| svg::Handle::from_memory(ALL_DISPLAYS_ICON_SVG))
        .clone()
}

fn now_playing_note_handle() -> svg::Handle {
    static H: OnceLock<svg::Handle> = OnceLock::new();
    H.get_or_init(|| svg::Handle::from_memory(NOW_PLAYING_NOTE_SVG))
        .clone()
}

// ============================================================================
// Theme & Partial-Damage-Safe ThrowBeam Studio Widget Styles
// ============================================================================

pub fn throwbeam_theme() -> Theme {
    Theme::custom(
        "ThrowBeam Studio",
        Palette {
            background: AP_BG_BACKDROP,
            text: AP_TEXT_PRIMARY,
            primary: AP_BLUE,
            success: AP_GREEN,
            warning: AP_ORANGE,
            danger: AP_RED,
        },
    )
}

pub fn studio_root_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(AP_BG_BACKDROP)),
        border: Border::default(),
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Primary ThrowBeam Control Sheet container (`radius: 28.0`).
pub fn control_sheet_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(AP_SHEET_GLASS)),
        border: Border {
            color: AP_SHEET_BORDER,
            width: 1.0,
            radius: 28.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Recessed capsule trough holding the 3-way Display Mode segmented control.
pub fn mode_trough_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(AP_TROUGH_DARK)),
        border: Border {
            color: AP_PILL_BORDER,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn glass_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(AP_FLOATING_IDLE)),
        border: Border {
            color: AP_FLOATING_IDLE_BORDER,
            width: 1.0,
            radius: 20.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn elevated_tile_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(AP_PILL_IDLE)),
        border: Border {
            color: AP_PILL_BORDER,
            width: 1.0,
            radius: 14.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn warning_banner_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(mix_rgb(AP_SHEET_GLASS, AP_RED, 0.16))),
        border: Border {
            color: mix_rgb(AP_SHEET_GLASS, AP_RED, 0.58),
            width: 1.0,
            radius: 16.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn status_pill_style(accent: Color) -> impl Fn(&Theme) -> container::Style {
    let fill = mix_rgb(AP_SHEET_GLASS, accent, 0.18);
    let stroke = mix_rgb(AP_SHEET_GLASS, accent, 0.55);
    move |_theme: &Theme| container::Style {
        background: Some(Background::Color(fill)),
        border: Border {
            color: stroke,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

#[cfg(test)]
pub fn hero_card_style(is_streaming: bool) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| {
        let (surface, border_color) = if is_streaming {
            (AP_PILL_SELECTED, Color::WHITE)
        } else {
            (AP_PILL_IDLE, AP_PILL_BORDER)
        };
        container::Style {
            background: Some(Background::Color(surface)),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 24.0.into(),
            },
            shadow: Shadow::default(),
            ..Default::default()
        }
    }
}

pub fn studio_scrollable_style(_theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let scroller_color = match status {
        scrollable::Status::Hovered {
            is_horizontal_scrollbar_hovered,
            is_vertical_scrollbar_hovered,
            ..
        } if is_horizontal_scrollbar_hovered || is_vertical_scrollbar_hovered => {
            mix_rgb(AP_SHEET_BORDER, AP_TEXT_PRIMARY, 0.45)
        }
        scrollable::Status::Hovered { .. } => mix_rgb(AP_BG_BACKDROP, AP_SHEET_BORDER, 0.25),
        scrollable::Status::Dragged { .. } => AP_TEXT_PRIMARY,
        scrollable::Status::Active { .. } => mix_rgb(AP_BG_BACKDROP, AP_SHEET_BORDER, 0.18),
    };

    let rail = scrollable::Rail {
        background: Some(Background::Color(AP_BG_BACKDROP)),
        border: Border {
            color: AP_BG_BACKDROP,
            width: 0.0,
            radius: 3.0.into(),
        },
        scroller: scrollable::Scroller {
            background: Background::Color(scroller_color),
            border: Border {
                color: scroller_color,
                width: 0.0,
                radius: 3.0.into(),
            },
        },
    };

    scrollable::Style {
        container: container::Style::default(),
        vertical_rail: rail,
        horizontal_rail: rail,
        gap: Some(Background::Color(AP_BG_BACKDROP)),
        auto_scroll: scrollable::AutoScroll {
            background: Background::Color(AP_PILL_IDLE),
            border: Border {
                color: AP_PILL_BORDER,
                width: 1.0,
                radius: 12.0.into(),
            },
            shadow: Shadow::default(),
            icon: AP_TEXT_PRIMARY,
        },
    }
}

pub fn subtle_rule_style(_theme: &Theme) -> rule::Style {
    rule::Style {
        color: AP_FLOATING_IDLE_BORDER,
        radius: 0.0.into(),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}

pub fn throwbeam_input_style(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let (border_color, border_width) = match status {
        text_input::Status::Focused { .. } => (AP_BLUE, 1.5),
        text_input::Status::Hovered => (mix_rgb(AP_PILL_BORDER, AP_BLUE, 0.50), 1.0),
        text_input::Status::Active | text_input::Status::Disabled => (AP_PILL_BORDER, 1.0),
    };
    text_input::Style {
        background: Background::Color(AP_TROUGH_DARK),
        border: Border {
            color: border_color,
            width: border_width,
            radius: 12.0.into(),
        },
        icon: AP_TEXT_SECONDARY,
        placeholder: mix_rgb(AP_TROUGH_DARK, AP_TEXT_SECONDARY, 0.65),
        value: AP_TEXT_PRIMARY,
        selection: mix_rgb(AP_TROUGH_DARK, AP_BLUE, 0.35),
    }
}

/// Seamless capsule volume slider: minimal thick bar at rest, crisp circular thumb on hover/drag.
pub fn throwbeam_volume_slider_style(
    muted_or_zero: bool,
) -> impl Fn(&Theme, slider::Status) -> slider::Style {
    move |_theme: &Theme, status: slider::Status| {
        let fill_color = if muted_or_zero {
            AP_TRACK_UNFILLED
        } else {
            AP_TEXT_PRIMARY
        };
        let (rail_h, handle_r, handle_bg, border_w, border_c) = match status {
            slider::Status::Active => (7.0, 3.5, fill_color, 0.0, fill_color),
            slider::Status::Hovered => (8.0, 6.5, Color::WHITE, 1.0, AP_PILL_BORDER),
            slider::Status::Dragged => (8.0, 7.0, Color::WHITE, 1.0, AP_PILL_BORDER),
        };
        slider::Style {
            rail: slider::Rail {
                backgrounds: (
                    Background::Color(fill_color),
                    Background::Color(AP_TRACK_UNFILLED),
                ),
                width: rail_h,
                border: Border {
                    color: AP_TRACK_UNFILLED,
                    width: 0.0,
                    radius: (rail_h * 0.5).into(),
                },
            },
            handle: slider::Handle {
                shape: slider::HandleShape::Circle { radius: handle_r },
                background: Background::Color(handle_bg),
                border_width: border_w,
                border_color: border_c,
            },
        }
    }
}

/// Unselected dark frosted stadium capsule for receiver rows & `Move to This Computer`.
pub fn receiver_capsule_idle_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Hovered => (AP_PILL_HOVER, mix_rgb(AP_PILL_BORDER, Color::WHITE, 0.22)),
        button::Status::Pressed => (AP_PILL_PRESSED, AP_PILL_BORDER),
        button::Status::Active | button::Status::Disabled => (AP_PILL_IDLE, AP_PILL_BORDER),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: AP_TEXT_PRIMARY,
        border: Border {
            color: border,
            width: 1.0,
            radius: 24.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Selected luminous frosted-white stadium capsule for active ThrowBeam receivers (`Kitchen ✓`, `Living Room ✓`).
pub fn receiver_capsule_selected_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => AP_PILL_SELECTED_HOVER,
        button::Status::Pressed => AP_PILL_SELECTED_PRESSED,
        button::Status::Active | button::Status::Disabled => AP_PILL_SELECTED,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: AP_INK_DARK,
        border: Border {
            color: Color::WHITE,
            width: 1.0,
            radius: 24.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Segmented control capsule button when selected while actively streaming (luminous white pill).
pub fn mode_segment_live_selected_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => AP_PILL_SELECTED_HOVER,
        button::Status::Pressed => AP_PILL_SELECTED_PRESSED,
        button::Status::Active | button::Status::Disabled => AP_PILL_SELECTED,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: AP_INK_DARK,
        border: Border {
            color: Color::WHITE,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Segmented control capsule button when selected in idle standby (elevated frosted slate pill).
pub fn mode_segment_idle_selected_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => AP_PILL_HOVER,
        button::Status::Pressed => AP_PILL_PRESSED,
        button::Status::Active | button::Status::Disabled => AP_PILL_IDLE,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: AP_TEXT_PRIMARY,
        border: Border {
            color: mix_rgb(AP_PILL_BORDER, Color::WHITE, 0.25),
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Unselected segment inside the recessed Display Mode or Quality trough.
pub fn mode_segment_unselected_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, fg) = match status {
        button::Status::Hovered => (mix_rgb(AP_TROUGH_DARK, AP_PILL_IDLE, 0.55), AP_TEXT_PRIMARY),
        button::Status::Pressed => (AP_PILL_PRESSED, AP_TEXT_PRIMARY),
        button::Status::Disabled => (
            AP_TROUGH_DARK,
            mix_rgb(AP_TROUGH_DARK, AP_TEXT_SECONDARY, 0.45),
        ),
        button::Status::Active => (AP_TROUGH_DARK, AP_TEXT_SECONDARY),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: bg,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Subtle circular button on the sheet surface (e.g. refresh / speaker mute / max buttons).
pub fn sheet_icon_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Hovered => (AP_PILL_HOVER, AP_PILL_BORDER),
        button::Status::Pressed => (AP_PILL_PRESSED, AP_PILL_BORDER),
        button::Status::Disabled => (AP_TROUGH_DARK, AP_FLOATING_IDLE_BORDER),
        button::Status::Active => (AP_PILL_IDLE, AP_PILL_BORDER),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: AP_TEXT_PRIMARY,
        border: Border {
            color: border,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Flush speaker-endpoint button inside the Control Sheet.
pub fn speaker_endpoint_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => AP_PILL_IDLE,
        button::Status::Pressed => AP_PILL_PRESSED,
        button::Status::Active | button::Status::Disabled => AP_SHEET_GLASS,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: AP_TEXT_SECONDARY,
        border: Border {
            color: bg,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Floating ocean-teal / slate status card below the main Control Sheet.
pub fn floating_status_card_button_style(
    is_streaming: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let (bg, border) = if is_streaming {
            match status {
                button::Status::Hovered => (
                    AP_FLOATING_TEAL_HOVER,
                    mix_rgb(AP_FLOATING_TEAL_BORDER, Color::WHITE, 0.20),
                ),
                button::Status::Pressed => (
                    mix_rgb(AP_FLOATING_TEAL, AP_BG_BACKDROP, 0.18),
                    AP_FLOATING_TEAL_BORDER,
                ),
                button::Status::Active | button::Status::Disabled => {
                    (AP_FLOATING_TEAL, AP_FLOATING_TEAL_BORDER)
                }
            }
        } else {
            match status {
                button::Status::Hovered => (
                    AP_FLOATING_IDLE_HOVER,
                    mix_rgb(AP_FLOATING_IDLE_BORDER, Color::WHITE, 0.18),
                ),
                button::Status::Pressed => (AP_TROUGH_DARK, AP_FLOATING_IDLE_BORDER),
                button::Status::Active | button::Status::Disabled => {
                    (AP_FLOATING_IDLE, AP_FLOATING_IDLE_BORDER)
                }
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: AP_TEXT_PRIMARY,
            border: Border {
                color: border,
                width: 1.0,
                radius: 20.0.into(),
            },
            shadow: Shadow::default(),
            ..Default::default()
        }
    }
}

/// Centered bottom stadium capsule button (`All Speakers & TVs` / `Connect by IP…`).
pub fn bottom_capsule_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Hovered => (
            AP_BOTTOM_PILL_HOVER,
            mix_rgb(AP_BOTTOM_PILL_BORDER, Color::WHITE, 0.22),
        ),
        button::Status::Pressed => (AP_PILL_PRESSED, AP_BOTTOM_PILL_BORDER),
        button::Status::Active | button::Status::Disabled => {
            (AP_BOTTOM_PILL, AP_BOTTOM_PILL_BORDER)
        }
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: AP_TEXT_PRIMARY,
        border: Border {
            color: border,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

/// Compact pill toggle button for the `Start at Login` preference row inside the expandable drawer.
pub fn autostart_toggle_pill_style(
    enabled: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let (bg, fg, border_color) = if enabled {
            match status {
                button::Status::Hovered => (AP_BLUE_HOVER, Color::WHITE, AP_BLUE_HOVER),
                button::Status::Pressed => (AP_BLUE_PRESSED, Color::WHITE, AP_BLUE_PRESSED),
                button::Status::Disabled => (
                    mix_rgb(AP_FLOATING_IDLE, AP_BLUE, 0.48),
                    AP_TEXT_PRIMARY,
                    mix_rgb(AP_FLOATING_IDLE, AP_BLUE, 0.65),
                ),
                button::Status::Active => (AP_BLUE, Color::WHITE, AP_BLUE),
            }
        } else {
            match status {
                button::Status::Hovered => (
                    AP_PILL_HOVER,
                    AP_TEXT_PRIMARY,
                    mix_rgb(AP_PILL_BORDER, Color::WHITE, 0.20),
                ),
                button::Status::Pressed => (AP_PILL_PRESSED, AP_TEXT_PRIMARY, AP_PILL_BORDER),
                button::Status::Disabled => {
                    (AP_TROUGH_DARK, AP_TEXT_SECONDARY, AP_FLOATING_IDLE_BORDER)
                }
                button::Status::Active => (AP_PILL_IDLE, AP_TEXT_PRIMARY, AP_PILL_BORDER),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 999.0.into(),
            },
            shadow: Shadow::default(),
            ..Default::default()
        }
    }
}

/// Primary blue capsule button (used in modals & primary confirmations).
pub fn pill_button_primary(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => AP_BLUE_HOVER,
        button::Status::Pressed => AP_BLUE_PRESSED,
        button::Status::Disabled => AP_PILL_IDLE,
        button::Status::Active => AP_BLUE,
    };
    let fg = if matches!(status, button::Status::Disabled) {
        AP_TEXT_SECONDARY
    } else {
        Color::WHITE
    };
    let border_color = if matches!(status, button::Status::Disabled) {
        AP_PILL_BORDER
    } else {
        bg
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

#[cfg(test)]
pub fn pill_button_active_live(theme: &Theme, status: button::Status) -> button::Style {
    receiver_capsule_selected_style(theme, status)
}

pub fn pill_button_secondary(_theme: &Theme, status: button::Status) -> button::Style {
    let (bg, border) = match status {
        button::Status::Hovered => (AP_PILL_HOVER, mix_rgb(AP_PILL_BORDER, Color::WHITE, 0.20)),
        button::Status::Pressed => (AP_PILL_PRESSED, AP_PILL_BORDER),
        button::Status::Active | button::Status::Disabled => (AP_PILL_IDLE, AP_PILL_BORDER),
    };
    let fg = if matches!(status, button::Status::Disabled) {
        AP_TEXT_SECONDARY
    } else {
        AP_TEXT_PRIMARY
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: border,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn pill_button_danger(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => Color::from_rgb(1.000, 0.369, 0.329),
        button::Status::Pressed => Color::from_rgb(0.839, 0.200, 0.169),
        button::Status::Active | button::Status::Disabled => mix_rgb(AP_SHEET_GLASS, AP_RED, 0.22),
    };
    let fg = if matches!(status, button::Status::Hovered | button::Status::Pressed) {
        Color::WHITE
    } else {
        AP_RED
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: Border {
            color: mix_rgb(AP_SHEET_GLASS, AP_RED, 0.62),
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

// ============================================================================
// Props, Formatting Helpers & ThrowBeam Control Sheet
// ============================================================================

/// Summary of a receiver stored in `CredentialVault` exposed for the "Forget Receiver" action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedReceiverEntry {
    pub device_id: String,
    pub endpoint_alias: String,
    pub display_name: String,
}

/// Properties & callbacks driving the ThrowBeam Control Sheet.
pub struct InspectorViewProps<'a, Message> {
    pub locale: Locale,
    pub snapshot: &'a InspectorSnapshot,
    pub tray_available: bool,
    pub discovered_devices: &'a [DiscoveredDevice],
    pub paired_receivers: &'a [PairedReceiverEntry],
    pub preferred_mode: CaptureModeChoice,
    pub quality_preset: StreamQualityPreset,
    pub volume_level: f32,
    pub volume_muted: bool,
    pub diagnostics_expanded: bool,
    pub doctor_copy_status: Option<&'a str>,
    pub autostart_enabled: bool,
    pub autostart_busy: bool,
    pub autostart_error: Option<&'a str>,
    pub require_verified_pairing: bool,
    pub stop_mirror_on_screen_lock: bool,
    pub inhibit_sleep_while_casting: bool,
    pub share_now_playing: bool,
    pub on_select_mode: fn(CaptureModeChoice) -> Message,
    pub on_select_quality: fn(StreamQualityPreset) -> Message,
    pub on_cast_mode: fn(DiscoveredDevice, CaptureModeChoice) -> Message,
    pub on_volume_changed: fn(f32) -> Message,
    pub on_toggle_mute: Message,
    pub on_max_volume: Message,
    pub on_toggle_diagnostics: Message,
    pub on_toggle_autostart: fn(bool) -> Message,
    pub on_toggle_require_verified_pairing: fn(bool) -> Message,
    pub on_toggle_stop_mirror_on_lock: fn(bool) -> Message,
    pub on_toggle_inhibit_sleep: fn(bool) -> Message,
    pub on_toggle_share_now_playing: fn(bool) -> Message,
    pub on_forget_receiver: fn(String, String, String) -> Message,
    pub on_stop: Message,
    pub on_refresh_discovery: Message,
    pub on_open_direct_ip: Message,
    pub on_copy_doctor: Message,
    pub on_quit: Message,
}

/// Formats the active capture -> encode pipeline badge for Stream Diagnostics in `locale`.
pub fn format_pipeline_badge_for(snap: &InspectorSnapshot, locale: Locale) -> Cow<'static, str> {
    if snap.audio_only {
        return Cow::Borrowed(locale.diag_pipeline_audio_only());
    }
    match snap.backend {
        Some(LinuxCodecBackend::VaApiHardware) => {
            let path = if snap.telemetry.capture_is_dmabuf {
                "DMA-BUF"
            } else {
                "MemFd"
            };
            Cow::Owned(format!("{path} → {}", snap.encoder_label))
        }
        Some(LinuxCodecBackend::CiscoOpenH264Fallback) | Some(LinuxCodecBackend::X264Fallback) => {
            Cow::Owned(format!("MemFd → {}", snap.encoder_label))
        }
        Some(LinuxCodecBackend::NvencHardware) => {
            Cow::Owned(format!("DMA-BUF → {}", snap.encoder_label))
        }
        None => Cow::Borrowed(locale.diag_pipeline_standby()),
    }
}

/// Formats the active capture -> encode pipeline badge in English (test helper).
#[cfg(test)]
pub fn format_pipeline_badge(snap: &InspectorSnapshot) -> Cow<'static, str> {
    format_pipeline_badge_for(snap, Locale::En)
}

/// Formats the timing lock badge (`NTP 0xD4 Phase-Locked` vs `PTP 0xD7 Phase-Locked`) in `locale`.
pub fn format_timing_badge_for(
    mode: Option<TimingMode>,
    clock_id: u64,
    locale: Locale,
) -> Cow<'static, str> {
    match mode {
        Some(TimingMode::PtpConfirmed) => Cow::Owned(locale.diag_timing_ptp_clock(clock_id)),
        Some(TimingMode::Ptp) => {
            if clock_id == 0 {
                Cow::Borrowed(locale.diag_timing_ptp_port_override())
            } else {
                Cow::Owned(locale.diag_timing_ptp_clock(clock_id))
            }
        }
        Some(TimingMode::NtpFallback) => Cow::Borrowed(locale.diag_timing_ntp_fallback()),
        Some(TimingMode::Ntp) => Cow::Borrowed(locale.diag_timing_ntp_direct()),
        None => Cow::Borrowed(locale.diag_not_negotiated()),
    }
}

/// Formats the timing lock badge in English (test helper).
#[cfg(test)]
pub fn format_timing_badge(mode: Option<TimingMode>, clock_id: u64) -> Cow<'static, str> {
    format_timing_badge_for(mode, clock_id, Locale::En)
}

/// Formats the active lossless `streamType = 96` audio format badge (e.g. `"48 kHz · 16-bit ALAC (0 dB)"`) in `locale`.
pub fn format_audio_format_badge_for(
    format: Option<RealtimeAudioFormat>,
    boost: bool,
    locale: Locale,
) -> Cow<'static, str> {
    match format {
        Some(fmt) => Cow::Borrowed(fmt.label(boost)),
        None => Cow::Borrowed(locale.diag_audio_standby(boost)),
    }
}

/// Formats the active lossless `streamType = 96` audio format badge in English (test helper).
#[cfg(test)]
pub fn format_audio_format_badge(
    format: Option<RealtimeAudioFormat>,
    boost: bool,
) -> Cow<'static, str> {
    format_audio_format_badge_for(format, boost, Locale::En)
}

/// Formats a byte count cleanly (`B`, `KB`, `MB`, `GB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// UTF-8-safe character truncation helper preventing pathological mDNS/error labels from
/// overflowing sheet headers or pills.
pub fn ellipsize_chars<'a>(input: &'a str, max_chars: usize) -> Cow<'a, str> {
    if max_chars <= 1 {
        return Cow::Borrowed("…");
    }
    let mut char_indices = input.char_indices();
    if char_indices.nth(max_chars).is_none() {
        return Cow::Borrowed(input);
    }
    let cut_byte = input
        .char_indices()
        .nth(max_chars - 1)
        .map(|(i, _)| i)
        .unwrap_or(input.len());
    let prefix = input[..cut_byte].trim_end();
    Cow::Owned(format!("{prefix}…"))
}

fn status_badge_pill<'a, Message: 'a>(label: &'a str, accent: Color) -> Element<'a, Message> {
    let text_color = mix_rgb(AP_TEXT_PRIMARY, accent, 0.28);
    container(
        text(label)
            .size(10)
            .color(text_color)
            .wrapping(text::Wrapping::None),
    )
    .padding([2, 7])
    .style(status_pill_style(accent))
    .into()
}

fn metric_kv_with_pill_row<'a, Message: 'a>(
    label: &'a str,
    value: impl Into<Cow<'a, str>>,
    pill_label: &'a str,
    pill_accent: Color,
) -> Element<'a, Message> {
    row![
        text(label)
            .size(12)
            .color(AP_TEXT_SECONDARY)
            .wrapping(text::Wrapping::None),
        container(
            row![
                text(value.into())
                    .size(12)
                    .color(AP_TEXT_PRIMARY)
                    .width(Length::Fill)
                    .wrapping(text::Wrapping::WordOrGlyph)
                    .align_x(iced::alignment::Horizontal::Right),
                status_badge_pill(pill_label, pill_accent),
            ]
            .spacing(6)
            .align_y(Alignment::Center)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .align_x(iced::alignment::Horizontal::Right)
        .clip(true),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

fn is_ntp_fallback_active(snap: &InspectorSnapshot) -> bool {
    matches!(snap.timing_mode, Some(TimingMode::NtpFallback))
        || matches!(
            snap.timing_fallback_reason,
            Some(
                TimingFallbackReason::ReceiverRejectedPtpSetup { .. }
                    | TimingFallbackReason::LocalPtpSyncFailed
            )
        )
}

fn timing_protocol_pill(snap: &InspectorSnapshot, locale: Locale) -> Option<(&'static str, Color)> {
    if is_ntp_fallback_active(snap) {
        return Some((locale.timing_protocol_ntp_fallback(), AP_ORANGE));
    }
    match (snap.timing_mode, snap.timing_protocol) {
        (Some(TimingMode::PtpConfirmed | TimingMode::Ptp), _)
        | (None, Some(TimingProtocol::Ptp)) => Some((locale.timing_protocol_ptp(), AP_GREEN)),
        (Some(TimingMode::Ntp), _) | (None, Some(TimingProtocol::Ntp)) => {
            Some((locale.timing_protocol_ntp(), AP_BLUE))
        }
        (Some(TimingMode::NtpFallback), _) => {
            Some((locale.timing_protocol_ntp_fallback(), AP_ORANGE))
        }
        (None, None) => None,
    }
}

fn abr_pill_spec(snap: &InspectorSnapshot, locale: Locale) -> (&'static str, Color) {
    let recovering = snap.abr_congestion_level == CongestionLevel::None
        && snap.target_bitrate_bps > snap.current_bitrate_bps;
    let label = locale.abr_congestion_label(snap.abr_congestion_level, recovering);
    let accent = match snap.abr_congestion_level {
        CongestionLevel::None if recovering => AP_BLUE,
        CongestionLevel::None => AP_GREEN,
        CongestionLevel::Mild | CongestionLevel::Moderate => AP_ORANGE,
        CongestionLevel::Severe => AP_RED,
    };
    (label, accent)
}

fn preference_toggle_row<'a, Message: Clone + 'a>(
    title: &'a str,
    hint: &'a str,
    enabled: bool,
    disabled: bool,
    locale: Locale,
    on_toggle: fn(bool) -> Message,
) -> Element<'a, Message> {
    let pill_label = if enabled {
        locale.autostart_on()
    } else {
        locale.autostart_off()
    };
    row![
        container(
            column![
                text(title)
                    .size(12)
                    .color(AP_TEXT_PRIMARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
                text(hint)
                    .size(11)
                    .color(AP_TEXT_SECONDARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(1)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .clip(true),
        button(text(pill_label).size(11).wrapping(text::Wrapping::None),)
            .padding([4, 12])
            .style(autostart_toggle_pill_style(enabled))
            .on_press_maybe((!disabled).then(|| on_toggle(!enabled))),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

fn metric_kv_row<'a, Message: 'a>(
    label: &'a str,
    value: impl Into<Cow<'a, str>>,
) -> Element<'a, Message> {
    row![
        text(label)
            .size(12)
            .color(AP_TEXT_SECONDARY)
            .wrapping(text::Wrapping::None),
        container(
            text(value.into())
                .size(12)
                .color(AP_TEXT_PRIMARY)
                .wrapping(text::Wrapping::WordOrGlyph)
                .align_x(iced::alignment::Horizontal::Right),
        )
        .width(Length::Fill)
        .align_x(iced::alignment::Horizontal::Right)
        .clip(true),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

/// Sanitizes raw discovery backend error strings so user-facing copy stays concise, calm,
/// and strictly free of legacy protocol branding.
fn sanitize_discovery_error(raw: &str, locale: Locale) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    const LEGACY_TOKEN: &[u8] = b"airplay";
    if !lower
        .as_bytes()
        .windows(LEGACY_TOKEN.len())
        .any(|w| w == LEGACY_TOKEN)
    {
        return trimmed.to_string();
    }
    let replacement = locale.wireless_display_noun();
    let mut out = String::with_capacity(trimmed.len());
    let lower_bytes = lower.as_bytes();
    let mut i = 0;
    while i < lower_bytes.len() {
        if lower_bytes[i..].starts_with(LEGACY_TOKEN) {
            out.push_str(replacement);
            i += LEGACY_TOKEN.len();
            if lower_bytes[i..].starts_with(b" 2") {
                i += 2;
            }
        } else {
            let ch = trimmed[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Computes the idle Control Sheet header subtitle and color for the current discovery state.
pub(crate) fn idle_discovery_header_subtitle(
    device_count: usize,
    discovery_state: &DiscoveryState,
    locale: Locale,
) -> (Cow<'static, str>, Color) {
    match (device_count, discovery_state) {
        (0, DiscoveryState::Scanning) => (
            Cow::Borrowed(locale.header_searching_network()),
            AP_TEXT_SECONDARY,
        ),
        (0, DiscoveryState::Ready) => (
            Cow::Borrowed(locale.no_receivers_found()),
            AP_TEXT_SECONDARY,
        ),
        (0, DiscoveryState::Error(_)) => (
            Cow::Borrowed(locale.header_discovery_unavailable()),
            AP_TEXT_SECONDARY,
        ),
        (n, DiscoveryState::Scanning) => (locale.header_receivers_refreshing(n), AP_TEXT_SECONDARY),
        (n, _) => (locale.header_receivers_available(n), AP_TEXT_SECONDARY),
    }
}

/// Computes the empty-list card heading and guidance text for the current discovery state.
pub(crate) fn empty_discovery_card_copy(
    discovery_state: &DiscoveryState,
    locale: Locale,
) -> (&'static str, Cow<'static, str>) {
    match discovery_state {
        DiscoveryState::Scanning => (
            locale.searching_for_receivers(),
            Cow::Borrowed(locale.empty_scanning_body()),
        ),
        DiscoveryState::Ready => (
            locale.no_receivers_found(),
            Cow::Borrowed(locale.empty_ready_body()),
        ),
        DiscoveryState::Error(msg) => {
            let cleaned = sanitize_discovery_error(msg, locale);
            let hint = if cleaned.is_empty() {
                Cow::Borrowed(locale.empty_error_body_generic())
            } else {
                Cow::Owned(locale.empty_error_body_with_detail(&ellipsize_chars(&cleaned, 72)))
            };
            (locale.header_discovery_unavailable(), hint)
        }
    }
}

/// Renders the ThrowBeam Control Sheet (test compatibility wrapper).
#[cfg(test)]
pub fn view_inspector<'a, Message: Clone + 'a>(
    props: InspectorViewProps<'a, Message>,
) -> Element<'a, Message> {
    static READY: DiscoveryState = DiscoveryState::Ready;
    view_inspector_with_discovery(props, &READY)
}

/// Renders the ThrowBeam Control Sheet with explicit discovery status.
pub fn view_inspector_with_discovery<'a, Message: Clone + 'a>(
    props: InspectorViewProps<'a, Message>,
    discovery_state: &'a DiscoveryState,
) -> Element<'a, Message> {
    let locale = props.locale;
    let snap = props.snapshot;
    let t = &snap.telemetry;
    let is_streaming = matches!(snap.phase, SessionPhase::Streaming);
    let is_scanning = matches!(discovery_state, DiscoveryState::Scanning);
    let is_active = matches!(
        snap.phase,
        SessionPhase::WaitingPortal
            | SessionPhase::Connecting
            | SessionPhase::WaitingPin { .. }
            | SessionPhase::Streaming
            | SessionPhase::Stopping
    );

    // 1. Top Sheet Header (Artwork Squircle + Title / Subtitle + Circular Refresh Button)
    let (sheet_title, sheet_subtitle, subtitle_color): (Cow<'a, str>, Cow<'a, str>, Color) =
        match &snap.phase {
            SessionPhase::Idle => match &snap.status_notice {
                Some(StatusNotice::StoppedOnScreenLock) => (
                    Cow::Borrowed("ThrowBeam"),
                    Cow::Borrowed(locale.status_stopped_screen_lock()),
                    AP_ORANGE,
                ),
                Some(StatusNotice::ReceiverForgotten { device_name }) => (
                    Cow::Borrowed("ThrowBeam"),
                    Cow::Owned(locale.status_receiver_forgotten(device_name)),
                    AP_GREEN,
                ),
                Some(StatusNotice::ForgetReceiverFailed { device_name }) => (
                    Cow::Borrowed("ThrowBeam"),
                    Cow::Owned(locale.status_receiver_forget_failed(device_name)),
                    AP_RED,
                ),
                _ => {
                    let (subtitle, color) = idle_discovery_header_subtitle(
                        props.discovered_devices.len(),
                        discovery_state,
                        locale,
                    );
                    (Cow::Borrowed("ThrowBeam"), subtitle, color)
                }
            },
            SessionPhase::WaitingPortal => (
                Cow::Borrowed("ThrowBeam"),
                Cow::Borrowed(locale.header_choose_display()),
                AP_ORANGE,
            ),
            SessionPhase::Connecting => (
                ellipsize_chars(snap.target_name.as_str(), 48),
                Cow::Borrowed(locale.status_connecting()),
                AP_TEXT_SECONDARY,
            ),
            SessionPhase::WaitingPin { device_name } => (
                ellipsize_chars(device_name.as_str(), 48),
                Cow::Borrowed(locale.header_enter_pin()),
                AP_ORANGE,
            ),
            SessionPhase::Streaming => {
                let detail = if snap.audio_only || snap.active_mode.is_audio_only() {
                    Cow::Owned(format!(
                        "{}  ·  {}",
                        snap.active_mode.active_badge_for(locale),
                        format_audio_format_badge_for(
                            snap.audio_format,
                            snap.audio_gain_boost,
                            locale
                        )
                    ))
                } else if t.canvas_width > 0 && t.canvas_height > 0 {
                    Cow::Owned(format!(
                        "{}  ·  {}×{} @ {} fps",
                        snap.active_mode.active_badge_for(locale),
                        t.canvas_width,
                        t.canvas_height,
                        snap.fps
                    ))
                } else {
                    Cow::Owned(format!(
                        "{}  ·  {}",
                        snap.active_mode.active_badge_for(locale),
                        locale.lossless_audio()
                    ))
                };
                (
                    ellipsize_chars(snap.target_name.as_str(), 48),
                    detail,
                    AP_TEXT_SECONDARY,
                )
            }
            SessionPhase::Stopping => (
                Cow::Borrowed(locale.status_disconnecting()),
                Cow::Borrowed(locale.header_moving_back()),
                AP_TEXT_SECONDARY,
            ),
            SessionPhase::Error(err) => match &snap.status_notice {
                Some(StatusNotice::IdentityMismatch { device_name, .. }) => (
                    Cow::Borrowed(locale.identity_mismatch_title()),
                    ellipsize_chars(device_name.as_str(), 48),
                    AP_RED,
                ),
                Some(StatusNotice::ForgetReceiverFailed { device_name }) => (
                    Cow::Borrowed("ThrowBeam"),
                    Cow::Owned(locale.status_receiver_forget_failed(device_name)),
                    AP_RED,
                ),
                _ => (
                    Cow::Borrowed(locale.header_interrupted()),
                    ellipsize_chars(err.as_str(), 96),
                    AP_RED,
                ),
            },
        };

    let header_row = row![
        svg(artwork_handle()).width(46).height(46),
        container(
            column![
                text(sheet_title)
                    .size(17)
                    .color(AP_TEXT_PRIMARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
                text(sheet_subtitle)
                    .size(13)
                    .color(subtitle_color)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(2)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .clip(true),
        button(
            container(svg(refresh_icon_handle()).width(15).height(15))
                .center_x(Length::Shrink)
                .center_y(Length::Shrink),
        )
        .padding([7, 7])
        .style(sheet_icon_button_style)
        .on_press_maybe((!is_scanning).then_some(props.on_refresh_discovery)),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    // 2. Capsule Volume Slider Row (mute button — slider track — max volume button)
    let effective_vol = if props.volume_muted {
        0.0
    } else {
        props.volume_level.clamp(0.0, 1.0)
    };
    let muted_or_zero = props.volume_muted || effective_vol <= 0.005;

    let volume_row = row![
        button(svg(speaker_low_handle(muted_or_zero)).width(16).height(16))
            .padding([4, 5])
            .style(speaker_endpoint_button_style)
            .on_press(props.on_toggle_mute),
        slider(0.0_f32..=1.0_f32, effective_vol, props.on_volume_changed)
            .step(0.01_f32)
            .height(20)
            .style(throwbeam_volume_slider_style(muted_or_zero)),
        button(svg(speaker_high_handle()).width(16).height(16))
            .padding([4, 5])
            .style(speaker_endpoint_button_style)
            .on_press(props.on_max_volume),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    // 3. 4-Way Segmented Mode Capsule (`Mirror` · `Extend` · `Window…` · `Audio`)
    let is_streaming_or_stopping =
        matches!(snap.phase, SessionPhase::Streaming | SessionPhase::Stopping);
    let highlighted_mode = if is_streaming_or_stopping {
        snap.active_mode
    } else {
        props.preferred_mode
    };
    let connected_device_is_audio_only = is_active
        && snap.active_device_id.as_deref().is_some_and(|active_id| {
            props
                .discovered_devices
                .iter()
                .any(|d| d.id == active_id && d.is_audio_only())
        });

    let mut mode_segments = row![].spacing(3).align_y(Alignment::Center);
    for mode in CaptureModeChoice::ALL {
        let segment_disabled = connected_device_is_audio_only && !mode.is_audio_only();
        let is_selected = highlighted_mode == mode;
        let is_switching_window =
            is_streaming_or_stopping && snap.active_mode == CaptureModeChoice::SingleWindow;
        let label = locale.mode_segment_label(mode, is_switching_window);
        let seg_style: fn(&Theme, button::Status) -> button::Style =
            if is_selected && is_streaming_or_stopping {
                mode_segment_live_selected_style
            } else if is_selected {
                mode_segment_idle_selected_style
            } else {
                mode_segment_unselected_style
            };
        mode_segments = mode_segments.push(
            button(
                container(text(label).size(11).wrapping(text::Wrapping::None))
                    .width(Length::Fill)
                    .center_x(Length::Fill)
                    .clip(true),
            )
            .width(Length::Fill)
            .padding([7, 4])
            .style(seg_style)
            .on_press_maybe((!segment_disabled).then(|| (props.on_select_mode)(mode))),
        );
    }

    let mode_trough = container(mode_segments)
        .padding(3)
        .width(Length::Fill)
        .style(mode_trough_style);

    // 3b. Compact 1-Row Quality Preset Selector (hidden when Audio-Only mode is active)
    let hide_quality_row =
        highlighted_mode.is_audio_only() || (is_streaming_or_stopping && snap.audio_only);
    let active_quality = if is_streaming_or_stopping {
        snap.quality_preset
    } else {
        props.quality_preset
    };
    let quality_row: Option<Element<'a, Message>> = if hide_quality_row {
        None
    } else {
        let mut quality_segments = row![].spacing(3).align_y(Alignment::Center);
        for preset in StreamQualityPreset::ALL {
            let is_selected = active_quality == preset;
            let seg_style: fn(&Theme, button::Status) -> button::Style =
                if is_selected && is_streaming_or_stopping {
                    mode_segment_live_selected_style
                } else if is_selected {
                    mode_segment_idle_selected_style
                } else {
                    mode_segment_unselected_style
                };
            quality_segments = quality_segments.push(
                button(
                    container(
                        text(locale.quality_preset_label(preset))
                            .size(11)
                            .wrapping(text::Wrapping::None),
                    )
                    .width(Length::Fill)
                    .center_x(Length::Fill)
                    .clip(true),
                )
                .width(Length::Fill)
                .padding([5, 4])
                .style(seg_style)
                .on_press((props.on_select_quality)(preset)),
            );
        }
        let quality_trough = container(quality_segments)
            .padding(3)
            .width(Length::Fill)
            .style(mode_trough_style);
        Some(
            row![
                text(locale.quality_section_label())
                    .size(12)
                    .color(AP_TEXT_SECONDARY)
                    .wrapping(text::Wrapping::None),
                quality_trough,
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .width(Length::Fill)
            .into(),
        )
    };

    // 4. Pill Stack: `Move to This Computer` (when active) + Discovered Receiver Stadium Capsules
    let mut pills_col = column![].spacing(9).width(Length::Fill);

    if is_active {
        let move_back_pill = button(
            row![
                svg(move_to_computer_handle()).width(21).height(21),
                container(
                    text(locale.move_to_this_computer())
                        .size(15)
                        .color(AP_TEXT_PRIMARY)
                        .wrapping(text::Wrapping::None),
                )
                .width(Length::Fill)
                .clip(true),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        )
        .padding([12, 16])
        .width(Length::Fill)
        .style(receiver_capsule_idle_style)
        .on_press(props.on_stop.clone());

        pills_col = pills_col.push(move_back_pill);
    }

    if props.discovered_devices.is_empty() {
        let (empty_heading, empty_body) = empty_discovery_card_copy(discovery_state, locale);
        let empty_card = container(
            column![
                text(empty_heading)
                    .size(14)
                    .color(AP_TEXT_PRIMARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
                text(empty_body)
                    .size(12)
                    .color(AP_TEXT_SECONDARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(4),
        )
        .padding([14, 16])
        .width(Length::Fill)
        .style(elevated_tile_style);

        pills_col = pills_col.push(empty_card);
    } else {
        let launch_mode = if is_streaming_or_stopping {
            snap.active_mode
        } else {
            props.preferred_mode
        };

        for dev in props.discovered_devices {
            let raw_name = friendly_device_name(dev);
            let name = ellipsize_chars(&raw_name, 52).into_owned();
            let connected_here =
                is_active && snap.active_device_id.as_deref() == Some(dev.id.as_str());
            let icon_kind = classify_device_icon_for(dev);

            let sub_caption: Option<Cow<'static, str>> = if connected_here {
                match &snap.phase {
                    SessionPhase::Streaming => Some(Cow::Owned(format!(
                        "{}  ·  {}",
                        snap.active_mode.active_badge_for(locale),
                        ellipsize_chars(&snap.audio_label, 44)
                    ))),
                    SessionPhase::WaitingPortal => {
                        Some(Cow::Borrowed(locale.pill_select_display()))
                    }
                    SessionPhase::WaitingPin { .. } => Some(Cow::Borrowed(locale.pill_enter_pin())),
                    SessionPhase::Connecting => Some(Cow::Borrowed(locale.status_connecting())),
                    SessionPhase::Stopping => Some(Cow::Borrowed(locale.status_disconnecting())),
                    _ => None,
                }
            } else if dev.is_audio_only() {
                if dev.discovery_source == DiscoverySource::DirectIpGetInfo {
                    Some(Cow::Borrowed(locale.pill_audio_only_direct_ip()))
                } else {
                    Some(Cow::Borrowed(locale.pill_audio_only()))
                }
            } else if dev.discovery_source == DiscoverySource::DirectIpGetInfo {
                Some(Cow::Borrowed(locale.pill_direct_ip()))
            } else {
                None
            };

            let name_color = if connected_here {
                AP_INK_DARK
            } else {
                AP_TEXT_PRIMARY
            };
            let sub_color = if connected_here {
                AP_INK_SUBTLE
            } else {
                AP_TEXT_SECONDARY
            };

            let label_col = if let Some(sub) = sub_caption {
                column![
                    text(name)
                        .size(15)
                        .color(name_color)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    text(sub)
                        .size(12)
                        .color(sub_color)
                        .wrapping(text::Wrapping::WordOrGlyph),
                ]
                .spacing(1)
                .width(Length::Fill)
            } else {
                column![text(name)
                    .size(15)
                    .color(name_color)
                    .wrapping(text::Wrapping::WordOrGlyph)]
                .width(Length::Fill)
            };

            let mut pill_row = row![
                svg(device_icon_handle(icon_kind, connected_here))
                    .width(24)
                    .height(24),
                container(label_col).width(Length::Fill).clip(true),
            ]
            .spacing(12)
            .align_y(Alignment::Center);

            if connected_here {
                pill_row = pill_row.push(svg(checkmark_circle_handle()).width(22).height(22));
            }

            let pill_style: fn(&Theme, button::Status) -> button::Style = if connected_here {
                receiver_capsule_selected_style
            } else {
                receiver_capsule_idle_style
            };

            let action_msg = if connected_here {
                props.on_stop.clone()
            } else {
                let effective_launch_mode = if dev.is_audio_only() {
                    CaptureModeChoice::AudioOnly
                } else {
                    launch_mode
                };
                (props.on_cast_mode)(dev.clone(), effective_launch_mode)
            };

            pills_col = pills_col.push(
                button(pill_row)
                    .padding([12, 16])
                    .width(Length::Fill)
                    .style(pill_style)
                    .on_press(action_msg),
            );
        }
    }

    let mut main_col = column![header_row, volume_row, mode_trough]
        .spacing(12)
        .width(Length::Fill);
    if let Some(q_row) = quality_row {
        main_col = main_col.push(q_row);
    } else if is_streaming {
        if let Some(now_playing) = snap
            .now_playing_line
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let np_banner = container(
                row![
                    svg(now_playing_note_handle()).width(14).height(14),
                    text(locale.now_playing_label())
                        .size(11)
                        .color(AP_TEXT_SECONDARY)
                        .wrapping(text::Wrapping::None),
                    container(
                        text(ellipsize_chars(now_playing, 36))
                            .size(12)
                            .color(AP_TEXT_PRIMARY)
                            .wrapping(text::Wrapping::None),
                    )
                    .width(Length::Fill)
                    .clip(true),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([6, 12])
            .width(Length::Fill)
            .style(elevated_tile_style);
            main_col = main_col.push(np_banner);
        }
    }
    if let Some(StatusNotice::IdentityMismatch {
        device_id,
        endpoint_alias,
        device_name,
    }) = &snap.status_notice
    {
        let mismatch_card = container(
            column![
                text(locale.identity_mismatch_warning(device_name))
                    .size(12)
                    .color(AP_TEXT_PRIMARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
                row![
                    Space::new().width(Length::Fill),
                    button(
                        text(locale.forget_receiver())
                            .size(12)
                            .wrapping(text::Wrapping::None),
                    )
                    .padding([5, 12])
                    .style(pill_button_danger)
                    .on_press((props.on_forget_receiver)(
                        device_id.clone(),
                        endpoint_alias.clone(),
                        device_name.clone(),
                    )),
                ]
                .align_y(Alignment::Center),
            ]
            .spacing(8),
        )
        .padding([10, 12])
        .width(Length::Fill)
        .style(warning_banner_style);
        main_col = main_col.push(mismatch_card);
    }
    main_col = main_col.push(pills_col);

    let main_sheet = container(main_col)
        .padding([18, 18])
        .width(Length::Fill)
        .style(control_sheet_style);

    // 5. Secondary Floating Audio & Session Status Card
    let (floating_primary, floating_secondary): (Cow<'a, str>, Cow<'a, str>) = if is_streaming {
        let timing_short = if is_ntp_fallback_active(snap) {
            locale.timing_short_ntp_fallback()
        } else {
            match (snap.timing_mode, snap.timing_protocol) {
                (Some(TimingMode::PtpConfirmed | TimingMode::Ptp), _)
                | (None, Some(TimingProtocol::Ptp)) => locale.timing_short_ptp_locked(),
                (Some(TimingMode::Ntp), _) | (None, Some(TimingProtocol::Ntp)) => {
                    locale.timing_short_ntp_locked()
                }
                (Some(TimingMode::NtpFallback), _) => locale.timing_short_ntp_fallback(),
                (None, None) => locale.timing_short_syncing(),
            }
        };
        let secondary = if snap.audio_only || snap.active_mode.is_audio_only() {
            Cow::Owned(locale.floating_audio_only_active(timing_short))
        } else {
            Cow::Owned(
                locale
                    .floating_encode_latency(timing_short, t.avg_encode_latency_us as f64 / 1000.0),
            )
        };
        (
            Cow::Owned(format!(
                "{}  ·  {}",
                ellipsize_chars(&snap.target_name, 36),
                format_audio_format_badge_for(snap.audio_format, snap.audio_gain_boost, locale)
            )),
            secondary,
        )
    } else {
        let secondary = if props.tray_available {
            locale.floating_idle_secondary_tray()
        } else {
            locale.floating_idle_secondary_standalone()
        };
        (
            Cow::Borrowed(locale.floating_idle_primary()),
            Cow::Borrowed(secondary),
        )
    };

    let dots_glyph = if props.diagnostics_expanded {
        locale.btn_hide()
    } else {
        "••••"
    };

    let mut floating_row = row![
        svg(floating_wave_handle(is_streaming)).width(36).height(36),
        container(
            column![
                text(floating_primary)
                    .size(13)
                    .color(AP_TEXT_PRIMARY)
                    .wrapping(text::Wrapping::WordOrGlyph),
                text(floating_secondary)
                    .size(12)
                    .color(if is_streaming {
                        AP_TEXT_TEAL_SUB
                    } else {
                        AP_TEXT_SECONDARY
                    })
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(1)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .clip(true),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    if is_streaming && snap.auth_mode == Some(SessionAuthMode::TransientPin3939) {
        floating_row =
            floating_row.push(status_badge_pill(locale.auth_badge_unverified(), AP_ORANGE));
    }

    floating_row = floating_row.push(
        text(dots_glyph)
            .size(12)
            .color(if is_streaming {
                AP_TEXT_TEAL_SUB
            } else {
                AP_TEXT_SECONDARY
            })
            .wrapping(text::Wrapping::None),
    );

    let floating_card = button(floating_row)
        .padding([11, 14])
        .width(Length::Fill)
        .style(floating_status_card_button_style(is_streaming))
        .on_press(props.on_toggle_diagnostics);

    // 6. Optional Expandable Stream Diagnostics Drawer (Glass-Box Engine Telemetry + Doctor Bundle)
    let mut sheet_stack = column![main_sheet, floating_card]
        .spacing(12)
        .max_width(440)
        .width(Length::Fill);

    if props.diagnostics_expanded {
        let pipeline_badge = format_pipeline_badge_for(snap, locale);
        let timing_badge = format_timing_badge_for(snap.timing_mode, snap.clock_id, locale);
        let cipher_str = snap
            .video_cipher
            .map(|c| c.as_str())
            .unwrap_or_else(|| locale.diag_standby_lower());
        let res_str = if snap.audio_only {
            locale.diag_video_disabled_audio_only().to_string()
        } else if t.canvas_width > 0 && t.canvas_height > 0 {
            format!(
                "{}×{} @ {} fps ({:.2} ms)",
                t.canvas_width,
                t.canvas_height,
                snap.fps,
                t.avg_encode_latency_us as f64 / 1000.0
            )
        } else {
            locale.diag_canvas_standby(snap.fps)
        };
        let wifi_str: Cow<'static, str> = if t.wifi_signal_dbm != 0 || t.wifi_link_quality != 0 {
            Cow::Owned(format!(
                "{} dBm ({}/70)",
                t.wifi_signal_dbm, t.wifi_link_quality
            ))
        } else {
            Cow::Borrowed(locale.diag_wired_na())
        };

        let mut diag_col = column![
            row![
                text(locale.diag_title())
                    .size(14)
                    .color(AP_TEXT_PRIMARY)
                    .wrapping(text::Wrapping::None),
                Space::new().width(Length::Fill),
                button(
                    text(locale.diag_copy_report())
                        .size(12)
                        .wrapping(text::Wrapping::None)
                )
                .padding([5, 12])
                .style(pill_button_secondary)
                .on_press(props.on_copy_doctor),
            ]
            .align_y(Alignment::Center),
            rule::horizontal(1).style(subtle_rule_style),
            metric_kv_row(locale.diag_pipeline(), pipeline_badge),
            metric_kv_row(locale.diag_canvas_encode(), res_str),
        ]
        .spacing(5);

        if !snap.audio_only {
            let bitrate_row = if snap.current_bitrate_bps > 0 {
                let mbps = snap.current_bitrate_bps as f64 / 1_000_000.0;
                let preset_label = locale.quality_preset_label(snap.quality_preset);
                let (abr_label, abr_accent) = abr_pill_spec(snap, locale);
                metric_kv_with_pill_row(
                    locale.diag_bitrate(),
                    format!("{mbps:.1} Mbps · {preset_label}"),
                    abr_label,
                    abr_accent,
                )
            } else {
                metric_kv_row(locale.diag_bitrate(), locale.diag_bitrate_standby())
            };
            diag_col = diag_col.push(bitrate_row);
        }

        let clock_sync_row =
            if let Some((proto_label, proto_accent)) = timing_protocol_pill(snap, locale) {
                metric_kv_with_pill_row(
                    locale.diag_clock_sync(),
                    timing_badge,
                    proto_label,
                    proto_accent,
                )
            } else {
                metric_kv_row(locale.diag_clock_sync(), timing_badge)
            };
        diag_col = diag_col.push(clock_sync_row);

        let security_row = match snap.auth_mode {
            Some(SessionAuthMode::VerifiedEd25519) => metric_kv_with_pill_row(
                locale.diag_security(),
                locale.diag_auth_verified_detail(),
                locale.auth_badge_verified(),
                AP_GREEN,
            ),
            Some(SessionAuthMode::TransientPin3939) => metric_kv_with_pill_row(
                locale.diag_security(),
                locale.diag_auth_transient_detail(),
                locale.auth_badge_unverified(),
                AP_ORANGE,
            ),
            None => metric_kv_row(locale.diag_security(), locale.diag_not_negotiated()),
        };
        diag_col = diag_col.push(security_row);

        diag_col = diag_col.push(metric_kv_row(
            locale.diag_cipher_wifi(),
            if snap.audio_only {
                wifi_str.into_owned()
            } else {
                format!("{cipher_str} · {wifi_str}")
            },
        ));

        if !snap.audio_only {
            diag_col = diag_col
                .push(metric_kv_row(
                    locale.diag_video_sent(),
                    locale
                        .diag_video_frames(t.video_frames_sent, &format_bytes(t.video_bytes_sent)),
                ))
                .push(metric_kv_row(
                    locale.diag_keepalives_overruns(),
                    format!("{} / {}", t.static_keepalive_frames, t.ring_overruns),
                ));
        }

        diag_col = diag_col
            .push(metric_kv_row(
                locale.diag_audio_format(),
                format_audio_format_badge_for(snap.audio_format, snap.audio_gain_boost, locale),
            ))
            .push(metric_kv_row(
                locale.diag_audio_packets(),
                locale.diag_audio_packets_val(
                    t.audio_packets_sent,
                    t.audio_active_links,
                    t.audio_peak_level_permille / 10,
                ),
            ))
            .push(metric_kv_row(
                locale.diag_nacks_heartbeats(),
                format!(
                    "{} / {} · {} hb",
                    t.audio_nacks_received, t.audio_retransmits_sent, t.feedback_heartbeats_sent
                ),
            ));

        if let Some(copy_msg) = props.doctor_copy_status {
            diag_col = diag_col.push(text(copy_msg).size(12).color(AP_GREEN));
        }

        diag_col = diag_col
            .push(rule::horizontal(1).style(subtle_rule_style))
            .push(preference_toggle_row(
                locale.pref_require_verified_pairing(),
                locale.pref_require_verified_pairing_hint(),
                props.require_verified_pairing,
                false,
                locale,
                props.on_toggle_require_verified_pairing,
            ))
            .push(preference_toggle_row(
                locale.pref_stop_mirror_on_lock(),
                locale.pref_stop_mirror_on_lock_hint(),
                props.stop_mirror_on_screen_lock,
                false,
                locale,
                props.on_toggle_stop_mirror_on_lock,
            ))
            .push(preference_toggle_row(
                locale.pref_keep_awake(),
                locale.pref_keep_awake_hint(),
                props.inhibit_sleep_while_casting,
                false,
                locale,
                props.on_toggle_inhibit_sleep,
            ))
            .push(preference_toggle_row(
                locale.pref_share_now_playing(),
                locale.pref_share_now_playing_hint(),
                props.share_now_playing,
                false,
                locale,
                props.on_toggle_share_now_playing,
            ))
            .push(preference_toggle_row(
                locale.start_at_login(),
                locale.start_at_login_hint(),
                props.autostart_enabled,
                props.autostart_busy,
                locale,
                props.on_toggle_autostart,
            ));

        if let Some(err_msg) = props.autostart_error {
            let muted_red = mix_rgb(AP_FLOATING_IDLE, AP_RED, 0.78);
            diag_col = diag_col.push(
                text(ellipsize_chars(err_msg, 120))
                    .size(11)
                    .color(muted_red)
                    .wrapping(text::Wrapping::WordOrGlyph),
            );
        }

        if !props.paired_receivers.is_empty() {
            diag_col = diag_col
                .push(rule::horizontal(1).style(subtle_rule_style))
                .push(
                    text(locale.paired_receivers_section())
                        .size(11)
                        .color(AP_TEXT_SECONDARY)
                        .wrapping(text::Wrapping::None),
                );
            for paired in props.paired_receivers {
                let paired_row = row![
                    container(
                        text(ellipsize_chars(&paired.display_name, 34))
                            .size(12)
                            .color(AP_TEXT_PRIMARY)
                            .wrapping(text::Wrapping::None),
                    )
                    .width(Length::Fill)
                    .clip(true),
                    button(
                        text(locale.forget_receiver_short())
                            .size(11)
                            .wrapping(text::Wrapping::None),
                    )
                    .padding([3, 10])
                    .style(pill_button_danger)
                    .on_press((props.on_forget_receiver)(
                        paired.device_id.clone(),
                        paired.endpoint_alias.clone(),
                        paired.display_name.clone(),
                    )),
                ]
                .spacing(8)
                .align_y(Alignment::Center);
                diag_col = diag_col.push(paired_row);
            }
        }

        sheet_stack = sheet_stack.push(
            container(diag_col)
                .padding([12, 16])
                .width(Length::Fill)
                .style(glass_card_style),
        );
    }

    // 7. Bottom Centered Capsule Pills (`[ 📺  Connect by IP… ]` + `[ Quit ]`)
    let bottom_capsules = row![
        Space::new().width(Length::Fill),
        button(
            row![
                svg(all_displays_icon_handle()).width(16).height(16),
                text(locale.connect_by_ip())
                    .size(13)
                    .color(AP_TEXT_PRIMARY)
                    .wrapping(text::Wrapping::None),
            ]
            .spacing(7)
            .align_y(Alignment::Center),
        )
        .padding([8, 16])
        .style(bottom_capsule_button_style)
        .on_press(props.on_open_direct_ip),
        button(
            text(locale.btn_quit())
                .size(13)
                .color(AP_TEXT_SECONDARY)
                .wrapping(text::Wrapping::None),
        )
        .padding([8, 14])
        .style(pill_button_secondary)
        .on_press(props.on_quit),
        Space::new().width(Length::Fill),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    sheet_stack = sheet_stack.push(bottom_capsules);

    let centered_shell = container(sheet_stack)
        .width(Length::Fill)
        .center_x(Length::Fill)
        .padding([16, 16]);

    let scroll = scrollable(centered_shell)
        .width(Length::Fill)
        .height(Length::Fill)
        .direction(scrollable::Direction::Vertical(
            scrollable::Scrollbar::new()
                .width(5)
                .scroller_width(5)
                .margin(2),
        ))
        .style(studio_scrollable_style);

    container(scroll)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(studio_root_style)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_tiny_skia_safe_border(border: Border) {
        if border.width > 0.0 {
            assert_eq!(
                border.color.a, 1.0,
                "visible border color must be opaque for deterministic partial-damage redraws"
            );
            let radii = <[f32; 4]>::from(border.radius);
            for r in radii {
                assert!(
                    r == 0.0 || r > border.width / 2.0,
                    "border radius {r} must be 0 or > border.width / 2.0 ({}) to stay on tiny-skia simple_border path",
                    border.width / 2.0
                );
            }
        }
    }

    fn assert_tiny_skia_safe_container(style: container::Style) {
        assert_eq!(
            style.shadow.color.a, 0.0,
            "container shadow alpha must be 0.0 (iced_tiny_skia draws shadows with clip_mask = None)"
        );
        assert_eq!(style.shadow.blur_radius, 0.0);
        if let Some(bg) = style.background {
            match bg {
                Background::Color(c) => {
                    assert_eq!(c.a, 1.0, "container background must be opaque solid color")
                }
                Background::Gradient(_) => {
                    panic!("avoid gradient fills on frequently damaged tiny-skia containers")
                }
            }
        }
        assert_tiny_skia_safe_border(style.border);
    }

    fn assert_tiny_skia_safe_button(style: button::Style) {
        assert_eq!(
            style.shadow.color.a, 0.0,
            "button shadow alpha must be 0.0 (iced_tiny_skia draws shadows with clip_mask = None)"
        );
        assert_eq!(style.shadow.blur_radius, 0.0);
        if let Some(Background::Color(c)) = style.background {
            assert_eq!(c.a, 1.0, "button background must be opaque solid color");
        } else {
            panic!("button must use solid Background::Color");
        }
        assert_tiny_skia_safe_border(style.border);
    }

    fn assert_tiny_skia_safe_slider(style: slider::Style) {
        for bg in [style.rail.backgrounds.0, style.rail.backgrounds.1] {
            match bg {
                Background::Color(c) => {
                    assert_eq!(
                        c.a, 1.0,
                        "slider rail background must be opaque solid color"
                    );
                }
                Background::Gradient(_) => panic!("slider rail must use solid Background::Color"),
            }
        }
        assert_tiny_skia_safe_border(style.rail.border);
        match style.handle.background {
            Background::Color(c) => {
                assert_eq!(
                    c.a, 1.0,
                    "slider handle background must be opaque solid color"
                );
            }
            Background::Gradient(_) => panic!("slider handle must use solid Background::Color"),
        }
        if style.handle.border_width > 0.0 {
            assert_eq!(style.handle.border_color.a, 1.0);
        }
    }

    #[test]
    fn test_all_studio_styles_are_tiny_skia_partial_damage_safe() {
        let theme = throwbeam_theme();

        assert_tiny_skia_safe_container(studio_root_style(&theme));
        assert_tiny_skia_safe_container(control_sheet_style(&theme));
        assert_tiny_skia_safe_container(mode_trough_style(&theme));
        assert_tiny_skia_safe_container(glass_card_style(&theme));
        assert_tiny_skia_safe_container(elevated_tile_style(&theme));
        assert_tiny_skia_safe_container(warning_banner_style(&theme));
        assert_tiny_skia_safe_container(hero_card_style(false)(&theme));
        assert_tiny_skia_safe_container(hero_card_style(true)(&theme));
        for accent in [AP_BLUE, AP_GREEN, AP_ORANGE, AP_RED] {
            assert_tiny_skia_safe_container(status_pill_style(accent)(&theme));
        }

        let scroll_active = studio_scrollable_style(
            &theme,
            scrollable::Status::Active {
                is_horizontal_scrollbar_disabled: false,
                is_vertical_scrollbar_disabled: false,
            },
        );
        let scroll_hovered_content = studio_scrollable_style(
            &theme,
            scrollable::Status::Hovered {
                is_horizontal_scrollbar_hovered: false,
                is_vertical_scrollbar_hovered: false,
                is_horizontal_scrollbar_disabled: false,
                is_vertical_scrollbar_disabled: false,
            },
        );
        let scroll_hovered_thumb = studio_scrollable_style(
            &theme,
            scrollable::Status::Hovered {
                is_horizontal_scrollbar_hovered: false,
                is_vertical_scrollbar_hovered: true,
                is_horizontal_scrollbar_disabled: false,
                is_vertical_scrollbar_disabled: false,
            },
        );
        let scroll_dragged = studio_scrollable_style(
            &theme,
            scrollable::Status::Dragged {
                is_horizontal_scrollbar_dragged: false,
                is_vertical_scrollbar_dragged: true,
                is_horizontal_scrollbar_disabled: false,
                is_vertical_scrollbar_disabled: false,
            },
        );
        for st in [
            scroll_active,
            scroll_hovered_content,
            scroll_hovered_thumb,
            scroll_dragged,
        ] {
            assert_eq!(st.auto_scroll.shadow.color.a, 0.0);
            assert_eq!(st.container.shadow.color.a, 0.0);
            match st.vertical_rail.scroller.background {
                Background::Color(c) => assert_eq!(c.a, 1.0),
                Background::Gradient(_) => panic!("scroller must use solid Background::Color"),
            }
            if let Some(Background::Color(c)) = st.vertical_rail.background {
                assert_eq!(c.a, 1.0);
            }
            assert_tiny_skia_safe_border(st.vertical_rail.border);
            assert_tiny_skia_safe_border(st.vertical_rail.scroller.border);
        }
        let Background::Color(idle_thumb) = scroll_active.vertical_rail.scroller.background else {
            panic!("expected solid scroller color");
        };
        let Background::Color(hover_thumb) = scroll_hovered_thumb.vertical_rail.scroller.background
        else {
            panic!("expected solid scroller color");
        };
        let Background::Color(drag_thumb) = scroll_dragged.vertical_rail.scroller.background else {
            panic!("expected solid scroller color");
        };
        assert!(
            idle_thumb.r < AP_SHEET_BORDER.r && idle_thumb.r < hover_thumb.r && hover_thumb.r < drag_thumb.r,
            "idle scrollbar thumb must be recessed below AP_SHEET_BORDER and brighten on hover/drag"
        );

        for status in [
            text_input::Status::Active,
            text_input::Status::Hovered,
            text_input::Status::Focused { is_hovered: false },
            text_input::Status::Disabled,
        ] {
            let input = throwbeam_input_style(&theme, status);
            match input.background {
                Background::Color(c) => assert_eq!(c.a, 1.0),
                Background::Gradient(_) => panic!("input must use solid Background::Color"),
            }
            assert_tiny_skia_safe_border(input.border);
            assert_eq!(input.placeholder.a, 1.0);
            assert_eq!(input.selection.a, 1.0);
        }

        for muted in [false, true] {
            for s_status in [
                slider::Status::Active,
                slider::Status::Hovered,
                slider::Status::Dragged,
            ] {
                assert_tiny_skia_safe_slider(throwbeam_volume_slider_style(muted)(
                    &theme, s_status,
                ));
            }
        }

        for status in [
            button::Status::Active,
            button::Status::Hovered,
            button::Status::Pressed,
            button::Status::Disabled,
        ] {
            assert_tiny_skia_safe_button(receiver_capsule_idle_style(&theme, status));
            assert_tiny_skia_safe_button(receiver_capsule_selected_style(&theme, status));
            assert_tiny_skia_safe_button(mode_segment_live_selected_style(&theme, status));
            assert_tiny_skia_safe_button(mode_segment_idle_selected_style(&theme, status));
            assert_tiny_skia_safe_button(mode_segment_unselected_style(&theme, status));
            assert_tiny_skia_safe_button(sheet_icon_button_style(&theme, status));
            assert_tiny_skia_safe_button(speaker_endpoint_button_style(&theme, status));
            assert_tiny_skia_safe_button(floating_status_card_button_style(false)(&theme, status));
            assert_tiny_skia_safe_button(floating_status_card_button_style(true)(&theme, status));
            assert_tiny_skia_safe_button(bottom_capsule_button_style(&theme, status));
            assert_tiny_skia_safe_button(autostart_toggle_pill_style(false)(&theme, status));
            assert_tiny_skia_safe_button(autostart_toggle_pill_style(true)(&theme, status));
            assert_tiny_skia_safe_button(pill_button_primary(&theme, status));
            assert_tiny_skia_safe_button(pill_button_active_live(&theme, status));
            assert_tiny_skia_safe_button(pill_button_secondary(&theme, status));
            assert_tiny_skia_safe_button(pill_button_danger(&theme, status));
        }
    }

    #[test]
    fn test_classify_device_icon_distinguishes_display_speaker_and_smart_tvs() {
        assert_eq!(classify_device_icon("AppleTV11,1"), DeviceIconKind::Display);
        assert_eq!(classify_device_icon("AppleTV14,1"), DeviceIconKind::Display);
        assert_eq!(classify_device_icon(""), DeviceIconKind::Display);
        assert_eq!(
            classify_device_icon("AudioAccessory5,1"),
            DeviceIconKind::Speaker
        );
        assert_eq!(
            classify_device_icon("HomePod mini"),
            DeviceIconKind::Speaker
        );
        assert_eq!(classify_device_icon("LG webOS TV"), DeviceIconKind::SmartTv);

        // Capability-aware `classify_device_icon_for` always yields Speaker for audio-only targets
        let mut generic_speaker = DiscoveredDevice {
            id: "AA:BB:CC:DD:EE:77".to_string(),
            name: "Kitchen Sonos".to_string(),
            host_name: "Kitchen-Sonos.local".to_string(),
            ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 77)),
            port: 7000,
            model: "SonosEra100".to_string(),
            features: throwbeam_core::AirPlayFeatures(
                throwbeam_core::AirPlayFeatures::AUDIO
                    | throwbeam_core::AirPlayFeatures::AUDIO_ALAC,
            ),
            status_flags: throwbeam_core::AirPlayStatusFlags(0),
            public_key_hex: None,
            pairing_id: None,
            source_version: None,
            max_display_mode: None,
            keep_alive_send_stats_as_body: false,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::MdnsMulticast,
        };
        assert!(generic_speaker.is_audio_only());
        assert_eq!(
            classify_device_icon_for(&generic_speaker),
            DeviceIconKind::Speaker
        );
        generic_speaker.features = throwbeam_core::AirPlayFeatures(
            throwbeam_core::AirPlayFeatures::SCREEN_MIRRORING
                | throwbeam_core::AirPlayFeatures::AUDIO,
        );
        assert_eq!(
            classify_device_icon_for(&generic_speaker),
            DeviceIconKind::SmartTv
        );
    }

    #[test]
    fn test_pipeline_and_timing_badge_formatting() {
        let mut snap = InspectorSnapshot {
            backend: Some(LinuxCodecBackend::VaApiHardware),
            encoder_label: "Intel iHD VA-API EncSliceLP".to_string(),
            ..Default::default()
        };
        snap.telemetry.capture_is_dmabuf = true;
        assert_eq!(
            format_pipeline_badge(&snap),
            "DMA-BUF → Intel iHD VA-API EncSliceLP"
        );

        snap.backend = Some(LinuxCodecBackend::CiscoOpenH264Fallback);
        snap.encoder_label = "Cisco OpenH264".to_string();
        snap.telemetry.capture_is_dmabuf = false;
        assert_eq!(format_pipeline_badge(&snap), "MemFd → Cisco OpenH264");

        snap.backend = Some(LinuxCodecBackend::X264Fallback);
        snap.encoder_label = "libx264 Software".to_string();
        snap.telemetry.capture_is_dmabuf = false;
        assert_eq!(format_pipeline_badge(&snap), "MemFd → libx264 Software");

        snap.backend = Some(LinuxCodecBackend::NvencHardware);
        snap.encoder_label = "NVIDIA NVENC H.264".to_string();
        assert_eq!(format_pipeline_badge(&snap), "DMA-BUF → NVIDIA NVENC H.264");

        assert_eq!(
            format_timing_badge(Some(TimingMode::PtpConfirmed), 0x1234),
            "PTP 0xD7 Phase-Locked (ClockID 0x0000000000001234)"
        );
        assert_eq!(
            format_timing_badge(Some(TimingMode::Ptp), 0),
            "PTP 0xD7 Phase-Locked (Port Override)"
        );
        assert!(!format_timing_badge(Some(TimingMode::Ptp), 0).contains("Probing"));
        assert_eq!(
            format_timing_badge(Some(TimingMode::Ptp), 0x0011_22FF_FE33_4455),
            "PTP 0xD7 Phase-Locked (ClockID 0x001122FFFE334455)"
        );
        assert_eq!(
            format_timing_badge(Some(TimingMode::NtpFallback), 0),
            "NTP 0xD4 Phase-Locked (Fallback)"
        );
        assert_eq!(
            format_timing_badge(Some(TimingMode::Ntp), 0),
            "NTP 0xD4 Phase-Locked (0xD2/0xD3)"
        );
        assert_eq!(
            format_audio_format_badge(Some(RealtimeAudioFormat::Alac48kHz16BitStereo), false),
            "48 kHz · 16-bit ALAC (0 dB)"
        );
        assert_eq!(
            format_audio_format_badge(Some(RealtimeAudioFormat::Pcm48kHz16BitStereo), false),
            "48 kHz · 16-bit LPCM (0 dB)"
        );
        assert_eq!(
            format_audio_format_badge(Some(RealtimeAudioFormat::Alac44kHz16BitStereo), false),
            "44.1 kHz · 16-bit ALAC (0 dB)"
        );
        assert_eq!(format_audio_format_badge(None, false), "Standby (0 dB)");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(1_572_864), "1.50 MB");

        // Audio-only pipeline badge & ABR / Timing pill helpers
        let mut audio_snap = InspectorSnapshot {
            audio_only: true,
            active_mode: CaptureModeChoice::AudioOnly,
            timing_mode: Some(TimingMode::NtpFallback),
            timing_protocol: Some(TimingProtocol::Ntp),
            timing_fallback_reason: Some(TimingFallbackReason::LocalPtpSyncFailed),
            ..Default::default()
        };
        assert_eq!(
            format_pipeline_badge(&audio_snap),
            "PipeWire → Lossless Audio"
        );
        assert_eq!(
            timing_protocol_pill(&audio_snap, Locale::En),
            Some(("NTP fallback", AP_ORANGE))
        );
        audio_snap.timing_mode = Some(TimingMode::PtpConfirmed);
        audio_snap.timing_protocol = Some(TimingProtocol::Ptp);
        audio_snap.timing_fallback_reason = None;
        assert_eq!(
            timing_protocol_pill(&audio_snap, Locale::En),
            Some(("PTP", AP_GREEN))
        );
        audio_snap.current_bitrate_bps = 5_200_000;
        audio_snap.target_bitrate_bps = 5_200_000;
        audio_snap.abr_congestion_level = CongestionLevel::Severe;
        assert_eq!(
            abr_pill_spec(&audio_snap, Locale::En),
            ("Congested", AP_RED)
        );
        audio_snap.abr_congestion_level = CongestionLevel::None;
        audio_snap.target_bitrate_bps = 8_000_000;
        assert_eq!(
            abr_pill_spec(&audio_snap, Locale::En),
            ("Recovering", AP_BLUE)
        );
    }

    #[test]
    fn test_view_inspector_builds_across_all_phases_and_svgs_are_valid_utf8() {
        use std::net::{IpAddr, Ipv4Addr};
        use throwbeam_core::{AirPlayFeatures, AirPlayStatusFlags};

        for raw_svg in [
            THROWBEAM_ARTWORK_LIVE_SVG,
            REFRESH_ICON_SVG,
            SPEAKER_LOW_SVG,
            SPEAKER_MUTED_SVG,
            SPEAKER_HIGH_SVG,
            MOVE_TO_COMPUTER_SVG,
            DISPLAY_IDLE_SVG,
            DISPLAY_SELECTED_SVG,
            SPEAKER_IDLE_SVG,
            SPEAKER_SELECTED_SVG,
            SMART_TV_IDLE_SVG,
            SMART_TV_SELECTED_SVG,
            CHECKMARK_CIRCLE_DARK_SVG,
            FLOATING_WAVE_LIVE_SVG,
            FLOATING_WAVE_IDLE_SVG,
            ALL_DISPLAYS_ICON_SVG,
            NOW_PLAYING_NOTE_SVG,
        ] {
            let s = std::str::from_utf8(raw_svg).expect("embedded SVG must be valid UTF-8");
            assert!(s.starts_with("<svg ") && s.ends_with("</svg>"));
            assert!(
                !s.contains("fill-opacity"),
                "embedded SVGs must not use fill-opacity for tiny-skia determinism"
            );
        }

        let dev_atv = DiscoveredDevice {
            id: "AA:BB:CC:DD:EE:01".to_string(),
            name: "Living Room".to_string(),
            host_name: "Living-Room.local".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            port: 7000,
            model: "AppleTV11,1".to_string(),
            features: AirPlayFeatures(AirPlayFeatures::SCREEN_MIRRORING | AirPlayFeatures::AUDIO),
            status_flags: AirPlayStatusFlags(0),
            public_key_hex: None,
            pairing_id: None,
            source_version: None,
            max_display_mode: Some((1920, 1080, 60)),
            keep_alive_send_stats_as_body: true,
            realtime_audio_formats: 0,
            discovery_source: DiscoverySource::MdnsMulticast,
        };
        let mut dev_direct = dev_atv.clone();
        dev_direct.id = "AA:BB:CC:DD:EE:FF".to_string();
        dev_direct.name = "Bedroom TV".to_string();
        dev_direct.model = "LG webOS TV".to_string();
        dev_direct.discovery_source = DiscoverySource::DirectIpGetInfo;

        let devices = vec![dev_atv.clone(), dev_direct];

        for phase in [
            SessionPhase::Idle,
            SessionPhase::WaitingPortal,
            SessionPhase::Connecting,
            SessionPhase::WaitingPin {
                device_name: "Living Room".to_string(),
            },
            SessionPhase::Streaming,
            SessionPhase::Stopping,
            SessionPhase::Error("Network unreachable".to_string()),
        ] {
            let mut snap = InspectorSnapshot {
                phase,
                active_device_id: Some(dev_atv.id.clone()),
                target_name: "Living Room".to_string(),
                active_mode: CaptureModeChoice::SingleWindow,
                ..Default::default()
            };
            snap.telemetry.canvas_width = 1920;
            snap.telemetry.canvas_height = 1080;

            for expanded in [false, true] {
                for (vol, muted) in [(0.0_f32, true), (0.65_f32, false), (1.0_f32, false)] {
                    let _elem_empty: Element<'_, ()> = view_inspector(InspectorViewProps {
                        locale: Locale::En,
                        snapshot: &snap,
                        tray_available: true,
                        discovered_devices: &[],
                        paired_receivers: &[],
                        preferred_mode: CaptureModeChoice::PrimaryMonitor,
                        quality_preset: StreamQualityPreset::Auto,
                        volume_level: vol,
                        volume_muted: muted,
                        diagnostics_expanded: expanded,
                        doctor_copy_status: Some("Copied diagnostic report to clipboard."),
                        autostart_enabled: false,
                        autostart_busy: false,
                        autostart_error: None,
                        require_verified_pairing: false,
                        stop_mirror_on_screen_lock: true,
                        inhibit_sleep_while_casting: true,
                        share_now_playing: true,
                        on_select_mode: |_| (),
                        on_select_quality: |_| (),
                        on_cast_mode: |_, _| (),
                        on_volume_changed: |_| (),
                        on_toggle_mute: (),
                        on_max_volume: (),
                        on_toggle_diagnostics: (),
                        on_toggle_autostart: |_| (),
                        on_toggle_require_verified_pairing: |_| (),
                        on_toggle_stop_mirror_on_lock: |_| (),
                        on_toggle_inhibit_sleep: |_| (),
                        on_toggle_share_now_playing: |_| (),
                        on_forget_receiver: |_, _, _| (),
                        on_stop: (),
                        on_refresh_discovery: (),
                        on_open_direct_ip: (),
                        on_copy_doctor: (),
                        on_quit: (),
                    });
                    let paired_entries = [PairedReceiverEntry {
                        device_id: dev_atv.id.clone(),
                        endpoint_alias: format!("{}:{}", dev_atv.ip, dev_atv.port),
                        display_name: "Living Room".to_string(),
                    }];
                    let _elem_populated: Element<'_, ()> = view_inspector(InspectorViewProps {
                        locale: Locale::En,
                        snapshot: &snap,
                        tray_available: false,
                        discovered_devices: &devices,
                        paired_receivers: &paired_entries,
                        preferred_mode: CaptureModeChoice::Virtual1080p60,
                        quality_preset: StreamQualityPreset::Hd60,
                        volume_level: vol,
                        volume_muted: muted,
                        diagnostics_expanded: expanded,
                        doctor_copy_status: None,
                        autostart_enabled: true,
                        autostart_busy: false,
                        autostart_error: Some("Background portal permission denied."),
                        require_verified_pairing: true,
                        stop_mirror_on_screen_lock: true,
                        inhibit_sleep_while_casting: false,
                        share_now_playing: true,
                        on_select_mode: |_| (),
                        on_select_quality: |_| (),
                        on_cast_mode: |_, _| (),
                        on_volume_changed: |_| (),
                        on_toggle_mute: (),
                        on_max_volume: (),
                        on_toggle_diagnostics: (),
                        on_toggle_autostart: |_| (),
                        on_toggle_require_verified_pairing: |_| (),
                        on_toggle_stop_mirror_on_lock: |_| (),
                        on_toggle_inhibit_sleep: |_| (),
                        on_toggle_share_now_playing: |_| (),
                        on_forget_receiver: |_, _, _| (),
                        on_stop: (),
                        on_refresh_discovery: (),
                        on_open_direct_ip: (),
                        on_copy_doctor: (),
                        on_quit: (),
                    });
                }
            }
        }

        assert_eq!(
            ellipsize_chars("Living Room", 20),
            Cow::Borrowed("Living Room")
        );
        assert_eq!(
            ellipsize_chars("客厅 Apple TV 4K Ultra HD Display", 12),
            "客厅 Apple TV…"
        );

        let snap_idle = InspectorSnapshot::default();
        for &loc in Locale::all() {
            for disc_state in [
                DiscoveryState::Scanning,
                DiscoveryState::Ready,
                DiscoveryState::Error("multicast socket unavailable".to_string()),
            ] {
                let _elem: Element<'_, ()> = view_inspector_with_discovery(
                    InspectorViewProps {
                        locale: loc,
                        snapshot: &snap_idle,
                        tray_available: true,
                        discovered_devices: &[],
                        paired_receivers: &[],
                        preferred_mode: CaptureModeChoice::PrimaryMonitor,
                        quality_preset: StreamQualityPreset::Auto,
                        volume_level: 0.5,
                        volume_muted: false,
                        diagnostics_expanded: true,
                        doctor_copy_status: None,
                        autostart_enabled: true,
                        autostart_busy: true,
                        autostart_error: None,
                        require_verified_pairing: false,
                        stop_mirror_on_screen_lock: true,
                        inhibit_sleep_while_casting: true,
                        share_now_playing: true,
                        on_select_mode: |_| (),
                        on_select_quality: |_| (),
                        on_cast_mode: |_, _| (),
                        on_volume_changed: |_| (),
                        on_toggle_mute: (),
                        on_max_volume: (),
                        on_toggle_diagnostics: (),
                        on_toggle_autostart: |_| (),
                        on_toggle_require_verified_pairing: |_| (),
                        on_toggle_stop_mirror_on_lock: |_| (),
                        on_toggle_inhibit_sleep: |_| (),
                        on_toggle_share_now_playing: |_| (),
                        on_forget_receiver: |_, _, _| (),
                        on_stop: (),
                        on_refresh_discovery: (),
                        on_open_direct_ip: (),
                        on_copy_doctor: (),
                        on_quit: (),
                    },
                    &disc_state,
                );
            }
        }
    }

    #[test]
    fn test_inspector_discovery_copy_states_and_zero_airplay_branding() {
        let (sub_scan, _) =
            idle_discovery_header_subtitle(0, &DiscoveryState::Scanning, Locale::En);
        assert_eq!(sub_scan, "Searching local network…");
        let (head_scan, body_scan) =
            empty_discovery_card_copy(&DiscoveryState::Scanning, Locale::En);
        assert_eq!(head_scan, "Searching for Receivers…");
        assert_eq!(
            body_scan,
            "Looking for compatible wireless displays and speakers on your local network."
        );
        assert!(!body_scan.to_ascii_lowercase().contains("airplay"));
        assert!(!body_scan.to_ascii_lowercase().contains("apple"));

        let (sub_ready, _) = idle_discovery_header_subtitle(0, &DiscoveryState::Ready, Locale::En);
        assert_eq!(sub_ready, "No receivers found");
        let (head_ready, body_ready) =
            empty_discovery_card_copy(&DiscoveryState::Ready, Locale::En);
        assert_eq!(head_ready, "No receivers found");
        assert_eq!(
            body_ready,
            "Ensure your wireless display or speaker is awake on the same network, then click Refresh or Connect by IP below."
        );
        assert!(body_ready.contains("Refresh"));
        assert!(body_ready.contains("Connect by IP"));
        assert!(!body_ready.to_ascii_lowercase().contains("apple"));

        let (sub_refresh_one, _) =
            idle_discovery_header_subtitle(1, &DiscoveryState::Scanning, Locale::En);
        assert_eq!(sub_refresh_one, "1 receiver · Refreshing…");
        let (sub_avail_two, _) =
            idle_discovery_header_subtitle(2, &DiscoveryState::Ready, Locale::En);
        assert_eq!(sub_avail_two, "2 receivers available");

        let err_state = DiscoveryState::Error("AirPlay 2 mDNS bind failed".to_string());
        let (sub_err, _) = idle_discovery_header_subtitle(0, &err_state, Locale::En);
        assert_eq!(sub_err, "Network discovery unavailable");
        let (head_err, body_err) = empty_discovery_card_copy(&err_state, Locale::En);
        assert_eq!(head_err, "Network discovery unavailable");
        assert!(body_err.contains("Refresh"));
        assert!(body_err.contains("Connect by IP"));
        assert!(
            !body_err.to_ascii_lowercase().contains("airplay"),
            "error copy must sanitize legacy branding: {body_err}"
        );

        // Verify sanitized error copy is AirPlay-free across all 8 locales
        for &loc in Locale::all() {
            let (_, loc_body) = empty_discovery_card_copy(&err_state, loc);
            assert!(
                !loc_body.to_ascii_lowercase().contains("airplay"),
                "error copy leaked AirPlay for {loc:?}: {loc_body}"
            );
        }
    }
}
