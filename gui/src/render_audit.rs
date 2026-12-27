// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use iced::{Color, Element, Font, Pixels, Point, Rectangle, Renderer, Size, Theme};
use iced_core::clipboard;
use iced_core::mouse;
use iced_core::renderer::{self as core_renderer, Renderer as CoreRenderer};
use iced_graphics::{damage, Viewport};
use iced_runtime::user_interface::{self, UserInterface};
use iced_tiny_skia::Layer;
use throwbeam_core::airplay2::{TimingFallbackReason, TimingProtocol};
use throwbeam_core::{
    AirPlayFeatures, AirPlayStatusFlags, CongestionLevel, DiscoveredDevice, DiscoverySource,
    MirrorCipherMode, RealtimeAudioFormat, SessionAuthMode, StreamQualityPreset, TimingMode,
};
use throwbeam_linux::LinuxCodecBackend;

use crate::dialogs::{view_direct_ip_modal, view_pin_modal};
use crate::engine::{InspectorSnapshot, SessionPhase, StatusNotice};
use crate::i18n::Locale;
use crate::inspector::{
    throwbeam_theme, view_inspector, InspectorViewProps, PairedReceiverEntry, AP_BG_BACKDROP,
    AP_SHEET_GLASS,
};
use crate::tray::{encode_rgba_png, render_tray_icon_sheet_png, CaptureModeChoice};

fn argb_u32_buffer_to_rgba_bytes(buf: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len() * 4);
    for &pixel in buf {
        let a = ((pixel >> 24) & 0xFF) as u8;
        let r = ((pixel >> 16) & 0xFF) as u8;
        let g = ((pixel >> 8) & 0xFF) as u8;
        let b = (pixel & 0xFF) as u8;
        out.extend_from_slice(&[r, g, b, a]);
    }
    out
}

/// Exact simulation of `iced_tiny_skia::window::compositor::present`, maintaining a persistent
/// `softbuffer`-format `u32` pixel buffer across partial-damage frames AND comparing every
/// incremental partial-damage frame pixel-for-pixel against a fresh full-surface render.
struct HeadlessWaylandSurface {
    renderer: Renderer,
    fresh_renderer: Renderer,
    ui_cache: Option<user_interface::Cache>,
    fresh_cache: Option<user_interface::Cache>,
    viewport: Viewport,
    background: Color,
    buffer: Vec<u32>,
    clip_mask: tiny_skia::Mask,
    prev_layers: Option<Vec<Layer>>,
}

impl HeadlessWaylandSurface {
    fn new(logical_w: u32, logical_h: u32, scale_factor: f32, background: Color) -> Self {
        let physical_w = ((logical_w as f32) * scale_factor).ceil() as u32;
        let physical_h = ((logical_h as f32) * scale_factor).ceil() as u32;
        let viewport =
            Viewport::with_physical_size(Size::new(physical_w, physical_h), scale_factor);
        Self {
            renderer: Renderer::new(Font::DEFAULT, Pixels(16.0)),
            fresh_renderer: Renderer::new(Font::DEFAULT, Pixels(16.0)),
            ui_cache: Some(user_interface::Cache::new()),
            fresh_cache: Some(user_interface::Cache::new()),
            viewport,
            background,
            buffer: vec![0u32; (physical_w as usize) * (physical_h as usize)],
            clip_mask: tiny_skia::Mask::new(physical_w, physical_h).expect("clip_mask"),
            prev_layers: None,
        }
    }

    fn step_and_verify_damage<'a, M: Clone + 'a>(
        &mut self,
        events: &[iced_core::Event],
        cursor: mouse::Cursor,
        theme: &Theme,
        label: &str,
        mut make_view: impl FnMut() -> Element<'a, M>,
    ) -> Vec<M> {
        let logical_size = self.viewport.logical_size();
        let physical_size = self.viewport.physical_size();
        let mut messages = Vec::new();
        let redraw_now = iced_core::time::Instant::now();
        let mut all_events: Vec<iced_core::Event> = events.to_vec();
        all_events.push(iced_core::Event::Window(
            iced_core::window::Event::RedrawRequested(redraw_now),
        ));

        // 1. Incremental Wayland surface path
        self.renderer.reset(Rectangle::with_size(logical_size));
        {
            let mut ui = UserInterface::build(
                make_view(),
                logical_size,
                self.ui_cache.take().expect("ui_cache"),
                &mut self.renderer,
            );
            let _ = ui.update(
                &all_events,
                cursor,
                &mut self.renderer,
                &mut clipboard::Null,
                &mut messages,
            );
            ui.draw(
                &mut self.renderer,
                theme,
                &core_renderer::Style {
                    text_color: theme.palette().text,
                },
                cursor,
            );
            self.ui_cache = Some(ui.into_cache());
        }

        let damage_rects = self
            .prev_layers
            .as_ref()
            .map(|last_layers| {
                damage::diff(
                    last_layers,
                    self.renderer.layers(),
                    |layer| vec![layer.bounds],
                    Layer::damage,
                )
            })
            .unwrap_or_else(|| vec![Rectangle::with_size(logical_size)]);

        if !damage_rects.is_empty() {
            self.prev_layers = Some(self.renderer.layers().to_vec());
            let grouped = damage::group(damage_rects, Rectangle::with_size(logical_size));
            let mut pixmap = tiny_skia::PixmapMut::from_bytes(
                bytemuck::cast_slice_mut(&mut self.buffer),
                physical_size.width,
                physical_size.height,
            )
            .expect("incremental pixmap");
            self.renderer.draw(
                &mut pixmap,
                &mut self.clip_mask,
                &self.viewport,
                &grouped,
                self.background,
            );
        }

        // 2. Fresh full-surface reference render
        let mut fresh_buf =
            vec![0u32; (physical_size.width as usize) * (physical_size.height as usize)];
        let mut fresh_mask =
            tiny_skia::Mask::new(physical_size.width, physical_size.height).expect("fresh_mask");
        self.fresh_renderer
            .reset(Rectangle::with_size(logical_size));
        {
            let mut fresh_ui = UserInterface::build(
                make_view(),
                logical_size,
                self.fresh_cache.take().expect("fresh_cache"),
                &mut self.fresh_renderer,
            );
            let mut dummy = Vec::new();
            let _ = fresh_ui.update(
                &all_events,
                cursor,
                &mut self.fresh_renderer,
                &mut clipboard::Null,
                &mut dummy,
            );
            fresh_ui.draw(
                &mut self.fresh_renderer,
                theme,
                &core_renderer::Style {
                    text_color: theme.palette().text,
                },
                cursor,
            );
            self.fresh_cache = Some(fresh_ui.into_cache());
        }

        let mut fresh_pixmap = tiny_skia::PixmapMut::from_bytes(
            bytemuck::cast_slice_mut(&mut fresh_buf),
            physical_size.width,
            physical_size.height,
        )
        .expect("fresh pixmap");
        self.fresh_renderer.draw(
            &mut fresh_pixmap,
            &mut fresh_mask,
            &self.viewport,
            &[Rectangle::with_size(logical_size)],
            self.background,
        );

        // Compare incremental partial-damage buffer against fresh full render
        let mut mismatched_pixels = 0usize;
        let mut max_channel_diff = 0u8;
        let mut first_mismatch: Option<(u32, u32, u32, u32)> = None;
        for (idx, (&inc, &fr)) in self.buffer.iter().zip(fresh_buf.iter()).enumerate() {
            if inc != fr {
                let da = ((inc >> 24) as i16 - (fr >> 24) as i16).unsigned_abs() as u8;
                let dr =
                    (((inc >> 16) & 0xFF) as i16 - ((fr >> 16) & 0xFF) as i16).unsigned_abs() as u8;
                let dg =
                    (((inc >> 8) & 0xFF) as i16 - ((fr >> 8) & 0xFF) as i16).unsigned_abs() as u8;
                let db = ((inc & 0xFF) as i16 - (fr & 0xFF) as i16).unsigned_abs() as u8;
                let dmax = da.max(dr).max(dg).max(db);
                if dmax > 4 {
                    mismatched_pixels += 1;
                    max_channel_diff = max_channel_diff.max(dmax);
                    if first_mismatch.is_none() {
                        let px = (idx as u32) % physical_size.width;
                        let py = (idx as u32) / physical_size.width;
                        first_mismatch = Some((px, py, inc, fr));
                    }
                }
            }
        }
        assert_eq!(
            mismatched_pixels, 0,
            "partial-damage pixel corruption on step '{label}' (scale={}): {mismatched_pixels} pixels differed (max_diff={max_channel_diff}, first={first_mismatch:?})",
            self.viewport.scale_factor()
        );

        messages
    }

    /// Counts scanline rows containing vibrant primary blue (`#0A84FF`) button pixels.
    fn count_primary_blue_rows(&self) -> usize {
        let w = self.viewport.physical_size().width as usize;
        let h = self.viewport.physical_size().height as usize;
        let mut rows = 0usize;
        for y in 0..h {
            let row_slice = &self.buffer[y * w..(y + 1) * w];
            let has_blue = row_slice.iter().any(|&px| {
                let r = ((px >> 16) & 0xFF) as i32;
                let g = ((px >> 8) & 0xFF) as i32;
                let b = (px & 0xFF) as i32;
                r < 40 && (115..=155).contains(&g) && b > 235
            });
            if has_blue {
                rows += 1;
            }
        }
        rows
    }

    fn maybe_save_png(&self, preview_dir: Option<&Path>, name: &str) {
        let Some(dir) = preview_dir else {
            return;
        };
        let path = dir.join(name);
        let physical_size = self.viewport.physical_size();
        let rgba = argb_u32_buffer_to_rgba_bytes(&self.buffer);
        let png = encode_rgba_png(physical_size.width, physical_size.height, &rgba);
        let _ = fs::create_dir_all(dir);
        fs::write(path, png).expect("write preview PNG");
    }
}

fn make_dev(id: &str, name: &str, model: &str, ip_last: u8, direct: bool) -> DiscoveredDevice {
    DiscoveredDevice {
        id: id.to_string(),
        name: name.to_string(),
        host_name: format!("{}.local", name.replace(' ', "-")),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, ip_last)),
        port: 7000,
        model: model.to_string(),
        features: AirPlayFeatures(AirPlayFeatures::SCREEN_MIRRORING | AirPlayFeatures::AUDIO),
        status_flags: AirPlayStatusFlags(0),
        public_key_hex: None,
        pairing_id: None,
        source_version: None,
        max_display_mode: Some((1920, 1080, 60)),
        keep_alive_send_stats_as_body: true,
        realtime_audio_formats: 0,
        discovery_source: if direct {
            DiscoverySource::DirectIpGetInfo
        } else {
            DiscoverySource::MdnsMulticast
        },
    }
}

fn make_audio_speaker(
    id: &str,
    name: &str,
    model: &str,
    ip_last: u8,
    direct: bool,
) -> DiscoveredDevice {
    DiscoveredDevice {
        id: id.to_string(),
        name: name.to_string(),
        host_name: format!("{}.local", name.replace(' ', "-")),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, ip_last)),
        port: 7000,
        model: model.to_string(),
        features: AirPlayFeatures(
            AirPlayFeatures::AUDIO
                | AirPlayFeatures::AUDIO_ALAC
                | AirPlayFeatures::SUPPORTS_COREUTILS_PAIRING,
        ),
        status_flags: AirPlayStatusFlags(0),
        public_key_hex: None,
        pairing_id: None,
        source_version: None,
        max_display_mode: None,
        keep_alive_send_stats_as_body: false,
        realtime_audio_formats: 0,
        discovery_source: if direct {
            DiscoverySource::DirectIpGetInfo
        } else {
            DiscoverySource::MdnsMulticast
        },
    }
}

#[test]
fn test_headless_tiny_skia_rasterization_and_partial_damage_equivalence() {
    let preview_dir = std::env::var_os("THROWBEAM_UI_PREVIEW_DIR").map(std::path::PathBuf::from);
    let preview_ref = preview_dir.as_deref();
    let theme = throwbeam_theme();

    let devices = vec![
        make_dev("AA:11", "Living Room", "AppleTV14,1", 55, false),
        make_audio_speaker("BB:22", "Kitchen Speaker", "AudioAccessory5,1", 56, false),
        make_dev("CC:33", "Bedroom TV", "AppleTV11,1", 57, false),
        make_dev("DD:44", "Office 4K TV", "SmartTV1,1", 58, true),
    ];

    let mut snap_live = InspectorSnapshot {
        meta_generation: 1,
        phase: SessionPhase::Streaming,
        active_device_id: Some("AA:11".to_string()),
        target_name: "Living Room".to_string(),
        active_mode: CaptureModeChoice::PrimaryMonitor,
        quality_preset: StreamQualityPreset::Auto,
        current_bitrate_bps: 14_000_000,
        target_bitrate_bps: 14_000_000,
        abr_congestion_level: CongestionLevel::None,
        abr_adjustments_count: 0,
        audio_only: false,
        backend: Some(LinuxCodecBackend::VaApiHardware),
        encoder_label: "Intel iHD VA-API".to_string(),
        video_cipher: Some(MirrorCipherMode::HapDataStreamChaCha),
        auth_mode: Some(SessionAuthMode::VerifiedEd25519),
        timing_mode: Some(TimingMode::PtpConfirmed),
        timing_protocol: Some(TimingProtocol::Ptp),
        timing_fallback_reason: None,
        clock_id: 0x0011_22FF_FE33_4455,
        fps: 60,
        audio_format: Some(RealtimeAudioFormat::Alac48kHz16BitStereo),
        audio_gain_boost: false,
        audio_label: "ThrowBeam (Living Room)".to_string(),
        ..Default::default()
    };
    snap_live.telemetry.capture_is_dmabuf = true;
    snap_live.telemetry.canvas_width = 1920;
    snap_live.telemetry.canvas_height = 1080;
    snap_live.telemetry.avg_encode_latency_us = 4210;
    snap_live.telemetry.video_frames_sent = 3600;
    snap_live.telemetry.video_bytes_sent = 28_500_000;
    snap_live.telemetry.audio_packets_sent = 7500;
    snap_live.telemetry.audio_active_links = 2;
    snap_live.telemetry.audio_peak_level_permille = 680;
    snap_live.telemetry.wifi_signal_dbm = -44;
    snap_live.telemetry.wifi_link_quality = 66;
    snap_live.telemetry.feedback_heartbeats_sent = 30;

    let sheet_glass_rgb = (
        (AP_SHEET_GLASS.r * 255.0).round() as i16,
        (AP_SHEET_GLASS.g * 255.0).round() as i16,
        (AP_SHEET_GLASS.b * 255.0).round() as i16,
    );
    let assert_squircle_corners_unbled = |buf: &[u32], width: usize, label: &str| {
        // Artwork squircle (46x46) sits at (36..82, 34..80); pixels outside the rx=12 corners
        // MUST match AP_SHEET_GLASS with zero interior glow circle bleed!
        for (x, y) in [
            (36usize, 34usize),
            (38, 35),
            (35, 38),
            (81, 34),
            (79, 35),
            (36, 79),
            (81, 79),
            (79, 78),
        ] {
            let px = buf[y * width + x];
            let r = ((px >> 16) & 0xFF) as i16;
            let g = ((px >> 8) & 0xFF) as i16;
            let b = (px & 0xFF) as i16;
            let diff = (r - sheet_glass_rgb.0)
                .abs()
                .max((g - sheet_glass_rgb.1).abs())
                .max((b - sheet_glass_rgb.2).abs());
            assert!(
                diff <= 3,
                "{label}: glow circle bled outside 46x46 squircle corner at ({x}, {y}): got RGB({r},{g},{b}), expected AP_SHEET_GLASS RGB{sheet_glass_rgb:?}"
            );
        }
    };

    // 1. Streaming sheet (4-way mode trough + Quality Preset row + mixed TV & audio-only speaker)
    {
        let mut surf = HeadlessWaylandSurface::new(476, 720, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "streaming_initial",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_live,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.48,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf.buffer, 476, "01_streaming_sheet");
        surf.maybe_save_png(preview_ref, "01_streaming_sheet.png");
    }

    // 2. Idle sheet with devices
    {
        let mut surf = HeadlessWaylandSurface::new(476, 680, 1.0, AP_BG_BACKDROP);
        let snap_idle = InspectorSnapshot::default();
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "idle_populated",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_idle,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.72,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf.buffer, 476, "02_idle_sheet");
        surf.maybe_save_png(preview_ref, "02_idle_sheet.png");
    }

    // 2b. Idle empty state + Error state ("ThrowBeam" header & "ThrowBeam Interrupted" header)
    {
        let mut surf_empty = HeadlessWaylandSurface::new(476, 560, 1.0, AP_BG_BACKDROP);
        let snap_idle = InspectorSnapshot::default();
        surf_empty.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "idle_empty",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_idle,
                    tray_available: true,
                    discovered_devices: &[],
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.72,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf_empty.buffer, 476, "02b_idle_empty_sheet");
        surf_empty.maybe_save_png(preview_ref, "02b_idle_empty_sheet.png");

        let mut surf_err = HeadlessWaylandSurface::new(476, 680, 1.0, AP_BG_BACKDROP);
        let snap_err = InspectorSnapshot {
            phase: SessionPhase::Error("Connection reset by wireless display".to_string()),
            ..Default::default()
        };
        surf_err.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "error_sheet",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_err,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.72,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf_err.buffer, 476, "02c_error_sheet");
        surf_err.maybe_save_png(preview_ref, "02c_error_sheet.png");

        // 2d. Idle sheet with expanded drawer showing Preferences toggles (#0A84FF On pills)
        let mut surf_idle_drawer = HeadlessWaylandSurface::new(476, 1180, 1.0, AP_BG_BACKDROP);
        surf_idle_drawer.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "idle_drawer_autostart",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_idle,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.72,
                    volume_muted: false,
                    diagnostics_expanded: true,
                    doctor_copy_status: None,
                    autostart_enabled: true,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf_idle_drawer.buffer, 476, "02d_idle_drawer_autostart");
        assert!(
            surf_idle_drawer.count_primary_blue_rows() >= 18,
            "idle drawer preference 'On' pills must render in vibrant #0A84FF blue"
        );
        for y in 20..1160usize {
            for x in 468..476usize {
                let px = surf_idle_drawer.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "idle drawer autostart overflowed right margin at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        for y in 1176..1180usize {
            for x in 0..476usize {
                let px = surf_idle_drawer.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 28,
                    "idle drawer bottom clipped at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        surf_idle_drawer.maybe_save_png(preview_ref, "02d_idle_drawer_autostart.png");
    }

    // 3. Long receiver name overflow attack (46 chars + unbroken hostname)
    {
        let mut surf = HeadlessWaylandSurface::new(476, 720, 1.0, AP_BG_BACKDROP);
        let long_devs = vec![
            make_dev(
                "LL:01",
                "Master Bedroom Lounge 75-Inch 4K Smart TV",
                "SmartTV2,1",
                90,
                false,
            ),
            make_dev(
                "LL:02",
                "ConferenceRoomUpstairsUltraWideProjector4KNoSpaces",
                "AppleTV14,1",
                91,
                true,
            ),
        ];
        let mut s_long = snap_live.clone();
        s_long.active_device_id = Some("LL:01".to_string());
        s_long.target_name = "Master Bedroom Lounge 75-Inch 4K Smart TV".to_string();
        s_long.audio_label = "ThrowBeam (Master Bedroom Lounge 75-Inch 4K Smart TV)".to_string();
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "long_names",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &s_long,
                    tray_available: true,
                    discovered_devices: &long_devs,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::SingleWindow,
                    quality_preset: StreamQualityPreset::FullHd60,
                    volume_level: 0.65,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        // Verify right-side sheet margin (x = 462..475) has zero overflowing text pixels in header
        for y in 20..85usize {
            for x in 462..475usize {
                let px = surf.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 80,
                    "header title overflowed past sheet border at ({x}, {y}): pixel=0x{px:08X}"
                );
            }
        }
        surf.maybe_save_png(preview_ref, "03_long_names_attack.png");
    }

    // 4. Expanded diagnostics (476x1300 with live ABR bitrate + PTP badge + Security badge + copy toast + Preferences + bottom capsules)
    {
        let mut surf = HeadlessWaylandSurface::new(476, 1300, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "diagnostics_expanded",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_live,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.0,
                    volume_muted: true,
                    diagnostics_expanded: true,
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
                })
            },
        );
        // Verify right-edge scrollbar thumb is subtle/recessed at rest (never bright AP_SHEET_BORDER)
        for y in 20..1280usize {
            for x in 468..476usize {
                let px = surf.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "idle scrollbar rail was too bright at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        for y in 1296..1300usize {
            for x in 0..476usize {
                let px = surf.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 28,
                    "diagnostics_expanded bottom clipped at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        surf.maybe_save_png(preview_ref, "04_diagnostics_expanded.png");
    }

    // Tray & menu icon contact sheet (07_tray_icons.png)
    {
        let tray_png = render_tray_icon_sheet_png();
        assert_eq!(&tray_png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert!(tray_png.len() > 64 * 1024);
        if let Some(dir) = preview_ref {
            let _ = fs::create_dir_all(dir);
            fs::write(dir.join("07_tray_icons.png"), &tray_png).expect("write 07_tray_icons.png");
        }
    }

    {
        let mut surf = HeadlessWaylandSurface::new(448, 276, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(&[], mouse::Cursor::Unavailable, &theme, "pin_modal", || {
            view_pin_modal(Locale::En, "Living Room", "3939", None, |_| (), (), ())
        });
        assert!(
            surf.count_primary_blue_rows() >= 28,
            "PIN OK button must render at full >=28px capsule height"
        );
        surf.maybe_save_png(preview_ref, "05_pin_modal.png");

        let mut surf_ip = HeadlessWaylandSurface::new(468, 284, 1.0, AP_BG_BACKDROP);
        surf_ip.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "direct_ip_modal",
            || {
                view_direct_ip_modal(
                    Locale::En,
                    "192.168.1.55",
                    false,
                    false,
                    false,
                    None,
                    |_| (),
                    |_| (),
                    (),
                    (),
                )
            },
        );
        assert!(
            surf_ip.count_primary_blue_rows() >= 28,
            "Direct-IP Connect button must render at full >=28px capsule height"
        );
        surf_ip.maybe_save_png(preview_ref, "06_direct_ip_modal.png");

        // Non-LAN public IP confirmation modal (Allow non-LAN IP toggle checked -> Connect enabled)
        let mut surf_ip_nonlan = HeadlessWaylandSurface::new(468, 344, 1.0, AP_BG_BACKDROP);
        surf_ip_nonlan.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "direct_ip_modal_non_lan",
            || {
                view_direct_ip_modal(
                    Locale::En,
                    "203.0.113.42",
                    false,
                    true,
                    false,
                    None,
                    |_| (),
                    |_| (),
                    (),
                    (),
                )
            },
        );
        assert!(
            surf_ip_nonlan.count_primary_blue_rows() >= 28,
            "Direct-IP Connect button must render at full >=28px capsule height with non-LAN toggle checked"
        );

        let mut surf_pin_err = HeadlessWaylandSurface::new(448, 276, 1.0, AP_BG_BACKDROP);
        surf_pin_err.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "pin_modal_error",
            || {
                view_pin_modal(
                    Locale::En,
                    "Master Bedroom Lounge 75-Inch 4K Smart TV",
                    "3939",
                    Some("Please enter all 4 digits."),
                    |_| (),
                    (),
                    (),
                )
            },
        );
        assert!(
            surf_pin_err.count_primary_blue_rows() >= 28,
            "PIN modal button must NOT be crushed when error + 2-line device name are shown"
        );
        surf_pin_err.maybe_save_png(preview_ref, "05b_pin_modal_error.png");

        let mut surf_ip_err = HeadlessWaylandSurface::new(468, 284, 1.0, AP_BG_BACKDROP);
        surf_ip_err.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "direct_ip_modal_error",
            || {
                view_direct_ip_modal(
                    Locale::En,
                    "192.168.1.62",
                    false,
                    false,
                    false,
                    Some(
                        "Studio-Laptop is a desktop receiver (unsupported as a ThrowBeam display target).",
                    ),
                    |_| (),
                    |_| (),
                    (),
                    (),
                )
            },
        );
        assert!(
            surf_ip_err.count_primary_blue_rows() >= 28,
            "Direct-IP Connect button must NOT be crushed when 2-line error is shown"
        );
        surf_ip_err.maybe_save_png(preview_ref, "06b_direct_ip_modal_error.png");

        let mut surf_min = HeadlessWaylandSurface::new(408, 1220, 1.0, AP_BG_BACKDROP);
        let mut s_min = snap_live.clone();
        s_min.active_mode = CaptureModeChoice::SingleWindow;
        s_min.timing_mode = Some(TimingMode::Ptp);
        s_min.timing_protocol = Some(TimingProtocol::Ptp);
        s_min.clock_id = 0;
        surf_min.step_and_verify_damage(
            &[],
            mouse::Cursor::Available(Point::new(200.0, 102.0)),
            &theme,
            "min_width_408",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &s_min,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::SingleWindow,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.55,
                    volume_muted: false,
                    diagnostics_expanded: true,
                    doctor_copy_status: None,
                    autostart_enabled: true,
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
                })
            },
        );
        // Verify right outer backdrop margin & unhovered scrollbar (x = 398..408) have zero overflowing text or bright bar
        for y in 520..1200usize {
            for x in 398..408usize {
                let px = surf_min.buffer[y * 408 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "diagnostics row or idle scrollbar too bright at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        surf_min.maybe_save_png(preview_ref, "08_min_width_408.png");
    }

    // 4b. NEW v0.2.0 renders: Audio-Only streaming + Audio-Only diagnostics + ABR Congested/NTP Fallback + 720p60 min-width 408px
    {
        let mut snap_audio_only = InspectorSnapshot {
            meta_generation: 2,
            phase: SessionPhase::Streaming,
            active_device_id: Some("BB:22".to_string()),
            target_name: "Kitchen Speaker".to_string(),
            active_mode: CaptureModeChoice::AudioOnly,
            quality_preset: StreamQualityPreset::Auto,
            current_bitrate_bps: 0,
            target_bitrate_bps: 0,
            abr_congestion_level: CongestionLevel::None,
            abr_adjustments_count: 0,
            audio_only: true,
            backend: None,
            encoder_label: "Audio Only".to_string(),
            video_cipher: None,
            auth_mode: Some(SessionAuthMode::TransientPin3939),
            timing_mode: Some(TimingMode::Ntp),
            timing_protocol: Some(TimingProtocol::Ntp),
            timing_fallback_reason: Some(TimingFallbackReason::ReceiverLacksPtp),
            clock_id: 0,
            fps: 0,
            audio_format: Some(RealtimeAudioFormat::Alac44kHz16BitStereo),
            audio_gain_boost: false,
            audio_label: "ThrowBeam (Kitchen Speaker)".to_string(),
            now_playing_line: Some("Hans Zimmer — Time".to_string()),
            ..Default::default()
        };
        snap_audio_only.telemetry.audio_packets_sent = 9420;
        snap_audio_only.telemetry.audio_active_links = 1;
        snap_audio_only.telemetry.audio_peak_level_permille = 540;
        snap_audio_only.telemetry.wifi_signal_dbm = -51;
        snap_audio_only.telemetry.wifi_link_quality = 61;
        snap_audio_only.telemetry.feedback_heartbeats_sent = 42;

        // 09_audio_only_streaming.png (476x720) — includes compact Now Playing line + Unverified pill
        let mut surf_audio = HeadlessWaylandSurface::new(476, 720, 1.0, AP_BG_BACKDROP);
        surf_audio.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "audio_only_streaming",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_audio_only,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::AudioOnly,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.62,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf_audio.buffer, 476, "09_audio_only_streaming");
        surf_audio.maybe_save_png(preview_ref, "09_audio_only_streaming.png");

        // 09b_audio_only_diagnostics.png (476x1180)
        let mut surf_audio_diag = HeadlessWaylandSurface::new(476, 1180, 1.0, AP_BG_BACKDROP);
        surf_audio_diag.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "audio_only_diagnostics",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_audio_only,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::AudioOnly,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.62,
                    volume_muted: false,
                    diagnostics_expanded: true,
                    doctor_copy_status: None,
                    autostart_enabled: true,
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
                })
            },
        );
        for y in 20..1160usize {
            for x in 468..476usize {
                let px = surf_audio_diag.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "audio-only diagnostics overflowed at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        for y in 1176..1180usize {
            for x in 0..476usize {
                let px = surf_audio_diag.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 28,
                    "audio-only diagnostics bottom clipped at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        surf_audio_diag.maybe_save_png(preview_ref, "09b_audio_only_diagnostics.png");

        // 10_abr_congested_ntp_fallback.png (476x1260)
        let mut snap_congested = snap_live.clone();
        snap_congested.quality_preset = StreamQualityPreset::Auto;
        snap_congested.current_bitrate_bps = 5_200_000;
        snap_congested.target_bitrate_bps = 4_800_000;
        snap_congested.abr_congestion_level = CongestionLevel::Severe;
        snap_congested.abr_adjustments_count = 4;
        snap_congested.timing_mode = Some(TimingMode::NtpFallback);
        snap_congested.timing_protocol = Some(TimingProtocol::Ntp);
        snap_congested.timing_fallback_reason =
            Some(TimingFallbackReason::ReceiverRejectedPtpSetup { status: 461 });
        snap_congested.clock_id = 0;
        snap_congested.telemetry.wifi_signal_dbm = -76;
        snap_congested.telemetry.wifi_link_quality = 28;
        snap_congested.telemetry.audio_nacks_received = 14;
        snap_congested.telemetry.audio_retransmits_sent = 14;

        let mut surf_congested = HeadlessWaylandSurface::new(476, 1260, 1.0, AP_BG_BACKDROP);
        surf_congested.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "abr_congested_ntp_fallback",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_congested,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.72,
                    volume_muted: false,
                    diagnostics_expanded: true,
                    doctor_copy_status: None,
                    autostart_enabled: true,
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
                })
            },
        );
        for y in 20..1240usize {
            for x in 468..476usize {
                let px = surf_congested.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "congested diagnostics overflowed at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        surf_congested.maybe_save_png(preview_ref, "10_abr_congested_ntp_fallback.png");

        // 11_quality_720p60_min_width_408.png (408x1360)
        let mut snap_720 = snap_live.clone();
        snap_720.quality_preset = StreamQualityPreset::Hd60;
        snap_720.current_bitrate_bps = 6_800_000;
        snap_720.target_bitrate_bps = 7_500_000;
        snap_720.abr_congestion_level = CongestionLevel::None;
        snap_720.abr_adjustments_count = 2;
        snap_720.telemetry.canvas_width = 1280;
        snap_720.telemetry.canvas_height = 720;

        let mut surf_720 = HeadlessWaylandSurface::new(408, 1360, 1.0, AP_BG_BACKDROP);
        surf_720.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "quality_720p60_min_width_408",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_720,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Hd60,
                    volume_level: 0.65,
                    volume_muted: false,
                    diagnostics_expanded: true,
                    doctor_copy_status: None,
                    autostart_enabled: true,
                    autostart_busy: false,
                    autostart_error: None,
                    require_verified_pairing: true,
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
                })
            },
        );
        for y in 20..1340usize {
            for x in 398..408usize {
                let px = surf_720.buffer[y * 408 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "720p60 min-width 408px overflowed at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        for y in 1356..1360usize {
            for x in 0..408usize {
                let px = surf_720.buffer[y * 408 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 28,
                    "720p60 min-width 408px bottom clipped at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        surf_720.maybe_save_png(preview_ref, "11_quality_720p60_min_width_408.png");
    }

    // 5. Partial-damage stress loop across scale_factor = 1.0, 1.25 (fractional!), and 2.0 (HiDPI!)
    for scale in [1.0_f32, 1.25_f32, 2.0_f32] {
        let mut surf = HeadlessWaylandSurface::new(476, 900, scale, AP_BG_BACKDROP);
        let mut cur_snap = snap_live.clone();
        let mut cur_vol = 0.72_f32;
        let mut cur_muted = false;
        let mut cur_expanded = false;
        let mut cur_preset = StreamQualityPreset::Auto;
        let mut cur_autostart_enabled = false;
        let mut cur_autostart_busy = false;
        let mut cur_autostart_error: Option<&str> = None;

        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Available(Point::new(10.0, 10.0)),
            &theme,
            "init",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &cur_snap,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: cur_preset,
                    volume_level: cur_vol,
                    volume_muted: cur_muted,
                    diagnostics_expanded: cur_expanded,
                    doctor_copy_status: None,
                    autostart_enabled: cur_autostart_enabled,
                    autostart_busy: cur_autostart_busy,
                    autostart_error: cur_autostart_error,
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
                })
            },
        );

        for step in 0..18usize {
            let cursor_pt = Point::new(238.0, 45.0 + (step as f32) * 32.0);
            cur_snap.telemetry.video_frames_sent += 15;
            cur_snap.telemetry.avg_encode_latency_us = 3800 + (step as u64) * 95;
            cur_snap.telemetry.audio_packets_sent += 31;
            // Exercise ABR bitrate & congestion pill transitions under partial damage
            match step % 4 {
                0 => {
                    cur_snap.current_bitrate_bps = 14_000_000;
                    cur_snap.target_bitrate_bps = 14_000_000;
                    cur_snap.abr_congestion_level = CongestionLevel::None;
                }
                1 => {
                    cur_snap.current_bitrate_bps = 10_400_000;
                    cur_snap.target_bitrate_bps = 9_600_000;
                    cur_snap.abr_congestion_level = CongestionLevel::Moderate;
                    cur_snap.abr_adjustments_count += 1;
                }
                2 => {
                    cur_snap.current_bitrate_bps = 5_200_000;
                    cur_snap.target_bitrate_bps = 4_800_000;
                    cur_snap.abr_congestion_level = CongestionLevel::Severe;
                    cur_snap.abr_adjustments_count += 1;
                }
                _ => {
                    cur_snap.current_bitrate_bps = 7_100_000;
                    cur_snap.target_bitrate_bps = 8_500_000;
                    cur_snap.abr_congestion_level = CongestionLevel::None;
                }
            }
            if step == 5 {
                cur_vol = 0.35;
                cur_preset = StreamQualityPreset::Hd60;
                cur_snap.quality_preset = StreamQualityPreset::Hd60;
            } else if step == 6 {
                cur_vol = 0.0;
                cur_muted = true;
            } else if step == 7 {
                cur_vol = 1.0;
                cur_muted = false;
            } else if step == 10 {
                cur_expanded = true;
            } else if step == 11 {
                cur_autostart_busy = true;
            } else if step == 12 {
                cur_snap.timing_mode = Some(TimingMode::NtpFallback);
                cur_snap.timing_protocol = Some(TimingProtocol::Ntp);
                cur_snap.timing_fallback_reason = Some(TimingFallbackReason::LocalPtpSyncFailed);
                cur_autostart_busy = false;
                cur_autostart_enabled = true;
            } else if step == 14 {
                cur_autostart_error = Some("Desktop portal denied permission");
            } else if step == 15 {
                cur_autostart_error = None;
            } else if step == 16 {
                cur_expanded = false;
            }

            let evs = [iced_core::Event::Mouse(mouse::Event::CursorMoved {
                position: cursor_pt,
            })];
            surf.step_and_verify_damage(
                &evs,
                mouse::Cursor::Available(cursor_pt),
                &theme,
                &format!("hover_and_tick_{step}"),
                || {
                    view_inspector(InspectorViewProps {
                        locale: Locale::En,
                        snapshot: &cur_snap,
                        tray_available: true,
                        discovered_devices: &devices,
                        paired_receivers: &[],
                        preferred_mode: CaptureModeChoice::PrimaryMonitor,
                        quality_preset: cur_preset,
                        volume_level: cur_vol,
                        volume_muted: cur_muted,
                        diagnostics_expanded: cur_expanded,
                        doctor_copy_status: None,
                        autostart_enabled: cur_autostart_enabled,
                        autostart_busy: cur_autostart_busy,
                        autostart_error: cur_autostart_error,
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
                    })
                },
            );
        }
    }
}

#[test]
fn test_headless_tiny_skia_all_eight_locales_no_overflow_or_damage_corruption() {
    let theme = throwbeam_theme();
    let devices = vec![
        make_dev("AA:11", "Living Room", "AppleTV14,1", 55, false),
        make_audio_speaker("BB:22", "Kitchen Speaker", "AudioAccessory5,1", 56, false),
        make_dev("DD:44", "Office 4K TV", "SmartTV1,1", 58, true),
    ];

    let mut snap_live = InspectorSnapshot {
        meta_generation: 1,
        phase: SessionPhase::Streaming,
        active_device_id: Some("AA:11".to_string()),
        target_name: "Living Room".to_string(),
        active_mode: CaptureModeChoice::SingleWindow,
        quality_preset: StreamQualityPreset::FullHd60,
        current_bitrate_bps: 11_400_000,
        target_bitrate_bps: 10_200_000,
        abr_congestion_level: CongestionLevel::Moderate,
        abr_adjustments_count: 2,
        audio_only: false,
        backend: Some(LinuxCodecBackend::VaApiHardware),
        encoder_label: "Intel iHD VA-API".to_string(),
        video_cipher: Some(MirrorCipherMode::HapDataStreamChaCha),
        timing_mode: Some(TimingMode::NtpFallback),
        timing_protocol: Some(TimingProtocol::Ntp),
        timing_fallback_reason: Some(TimingFallbackReason::LocalPtpSyncFailed),
        clock_id: 0,
        fps: 60,
        audio_format: Some(RealtimeAudioFormat::Alac48kHz16BitStereo),
        audio_gain_boost: false,
        audio_label: "ThrowBeam (Living Room)".to_string(),
        ..Default::default()
    };
    snap_live.telemetry.capture_is_dmabuf = true;
    snap_live.telemetry.canvas_width = 1920;
    snap_live.telemetry.canvas_height = 1080;
    snap_live.telemetry.avg_encode_latency_us = 4210;
    snap_live.telemetry.video_frames_sent = 3600;
    snap_live.telemetry.video_bytes_sent = 28_500_000;
    snap_live.telemetry.audio_packets_sent = 7500;
    snap_live.telemetry.audio_active_links = 2;
    snap_live.telemetry.audio_peak_level_permille = 680;

    let paired_list = vec![PairedReceiverEntry {
        device_id: "AA:11".to_string(),
        endpoint_alias: "192.168.1.55:7000".to_string(),
        display_name: "Living Room".to_string(),
    }];

    for &loc in Locale::all() {
        for autostart_on in [false, true] {
            let mut snap_loc = snap_live.clone();
            snap_loc.auth_mode = Some(if autostart_on {
                SessionAuthMode::VerifiedEd25519
            } else {
                SessionAuthMode::TransientPin3939
            });
            let mut surf = HeadlessWaylandSurface::new(408, 1380, 1.0, AP_BG_BACKDROP);
            surf.step_and_verify_damage(
                &[],
                mouse::Cursor::Unavailable,
                &theme,
                &format!("locale_sheet_{}_autostart_{autostart_on}", loc.code()),
                || {
                    view_inspector(InspectorViewProps {
                        locale: loc,
                        snapshot: &snap_loc,
                        tray_available: true,
                        discovered_devices: &devices,
                        paired_receivers: &paired_list,
                        preferred_mode: CaptureModeChoice::SingleWindow,
                        quality_preset: StreamQualityPreset::FullHd60,
                        volume_level: 0.60,
                        volume_muted: false,
                        diagnostics_expanded: true,
                        doctor_copy_status: Some(loc.doctor_copy_copied()),
                        autostart_enabled: autostart_on,
                        autostart_busy: false,
                        autostart_error: None,
                        require_verified_pairing: autostart_on,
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
                    })
                },
            );
            // Right outer backdrop margin (x = 398..408) must stay free of text overflow
            for y in 20..1360usize {
                for x in 398..408usize {
                    let px = surf.buffer[y * 408 + x];
                    let r = ((px >> 16) & 0xFF) as u8;
                    assert!(
                        r < 42,
                        "locale {} (autostart={autostart_on}) overflowed right margin at ({x}, {y}): pixel=0x{px:08X} (r={r})",
                        loc.code()
                    );
                }
            }
        }

        // Idle sheet with expanded drawer (Preferences + Paired Receivers visible) across all 8 locales at 408px
        let snap_idle = InspectorSnapshot::default();
        for autostart_on in [false, true] {
            let mut surf_idle_exp = HeadlessWaylandSurface::new(408, 1260, 1.0, AP_BG_BACKDROP);
            surf_idle_exp.step_and_verify_damage(
                &[],
                mouse::Cursor::Unavailable,
                &theme,
                &format!(
                    "locale_idle_expanded_{}_autostart_{autostart_on}",
                    loc.code()
                ),
                || {
                    view_inspector(InspectorViewProps {
                        locale: loc,
                        snapshot: &snap_idle,
                        tray_available: true,
                        discovered_devices: &devices,
                        paired_receivers: &paired_list,
                        preferred_mode: CaptureModeChoice::PrimaryMonitor,
                        quality_preset: StreamQualityPreset::Auto,
                        volume_level: 0.72,
                        volume_muted: false,
                        diagnostics_expanded: true,
                        doctor_copy_status: None,
                        autostart_enabled: autostart_on,
                        autostart_busy: false,
                        autostart_error: None,
                        require_verified_pairing: autostart_on,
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
                    })
                },
            );
            for y in 20..1240usize {
                for x in 398..408usize {
                    let px = surf_idle_exp.buffer[y * 408 + x];
                    let r = ((px >> 16) & 0xFF) as u8;
                    assert!(
                        r < 42,
                        "locale {} idle expanded (autostart={autostart_on}) overflowed right margin at ({x}, {y}): pixel=0x{px:08X} (r={r})",
                        loc.code()
                    );
                }
            }
        }

        // Identity mismatch warning card + Forget Receiver button across all 8 locales at 408px
        {
            let snap_mismatch = InspectorSnapshot {
                phase: SessionPhase::Error("Pair-Verify signature mismatch".to_string()),
                status_notice: Some(StatusNotice::IdentityMismatch {
                    device_id: "AA:11".to_string(),
                    endpoint_alias: "192.168.1.55:7000".to_string(),
                    device_name: "Living Room".to_string(),
                }),
                ..Default::default()
            };
            let mut surf_mm = HeadlessWaylandSurface::new(408, 780, 1.0, AP_BG_BACKDROP);
            surf_mm.step_and_verify_damage(
                &[],
                mouse::Cursor::Unavailable,
                &theme,
                &format!("locale_identity_mismatch_{}", loc.code()),
                || {
                    view_inspector(InspectorViewProps {
                        locale: loc,
                        snapshot: &snap_mismatch,
                        tray_available: true,
                        discovered_devices: &devices,
                        paired_receivers: &paired_list,
                        preferred_mode: CaptureModeChoice::PrimaryMonitor,
                        quality_preset: StreamQualityPreset::Auto,
                        volume_level: 0.72,
                        volume_muted: false,
                        diagnostics_expanded: false,
                        doctor_copy_status: None,
                        autostart_enabled: false,
                        autostart_busy: false,
                        autostart_error: None,
                        require_verified_pairing: true,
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
                    })
                },
            );
            for y in 20..760usize {
                for x in 398..408usize {
                    let px = surf_mm.buffer[y * 408 + x];
                    let r = ((px >> 16) & 0xFF) as u8;
                    assert!(
                        r < 42,
                        "locale {} identity mismatch overflowed right margin at ({x}, {y}): pixel=0x{px:08X} (r={r})",
                        loc.code()
                    );
                }
            }
        }

        // Idle sheet with mixed displays + speaker and empty discovery states at 408px min-width
        for (list_tag, list_devs) in [("populated", devices.as_slice()), ("empty", &[][..])] {
            for (state_tag, disc_state) in [
                ("ready", crate::tray::DiscoveryState::Ready),
                ("scanning", crate::tray::DiscoveryState::Scanning),
            ] {
                let mut surf_idle = HeadlessWaylandSurface::new(408, 660, 1.0, AP_BG_BACKDROP);
                surf_idle.step_and_verify_damage(
                    &[],
                    mouse::Cursor::Unavailable,
                    &theme,
                    &format!("locale_idle_{list_tag}_{state_tag}_{}", loc.code()),
                    || {
                        crate::inspector::view_inspector_with_discovery(
                            InspectorViewProps {
                                locale: loc,
                                snapshot: &snap_idle,
                                tray_available: true,
                                discovered_devices: list_devs,
                                paired_receivers: &[],
                                preferred_mode: CaptureModeChoice::PrimaryMonitor,
                                quality_preset: StreamQualityPreset::Auto,
                                volume_level: 0.72,
                                volume_muted: false,
                                diagnostics_expanded: false,
                                doctor_copy_status: None,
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
                            },
                            &disc_state,
                        )
                    },
                );
                for y in 20..640usize {
                    for x in 398..408usize {
                        let px = surf_idle.buffer[y * 408 + x];
                        let r = ((px >> 16) & 0xFF) as u8;
                        assert!(
                            r < 42,
                            "locale {} idle ({list_tag}/{state_tag}) overflowed right margin at ({x}, {y}): pixel=0x{px:08X} (r={r})",
                            loc.code()
                        );
                    }
                }
            }
        }

        let mut surf_pin = HeadlessWaylandSurface::new(448, 276, 1.0, AP_BG_BACKDROP);
        surf_pin.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            &format!("locale_pin_{}", loc.code()),
            || {
                view_pin_modal(
                    loc,
                    "Living Room",
                    "3939",
                    Some(loc.pin_error_four_digits()),
                    |_| (),
                    (),
                    (),
                )
            },
        );
        assert!(
            surf_pin.count_primary_blue_rows() >= 28,
            "locale {} PIN modal OK button crushed",
            loc.code()
        );

        let mut surf_ip = HeadlessWaylandSurface::new(468, 284, 1.0, AP_BG_BACKDROP);
        let macos_err = loc.direct_ip_error_macos("Studio-Laptop");
        surf_ip.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            &format!("locale_ip_{}", loc.code()),
            || {
                view_direct_ip_modal(
                    loc,
                    "192.168.1.55",
                    false,
                    false,
                    false,
                    Some(&macos_err),
                    |_| (),
                    |_| (),
                    (),
                    (),
                )
            },
        );
        assert!(
            surf_ip.count_primary_blue_rows() >= 28,
            "locale {} Direct-IP modal Connect button crushed",
            loc.code()
        );

        let mut surf_ip_pub = HeadlessWaylandSurface::new(468, 356, 1.0, AP_BG_BACKDROP);
        surf_ip_pub.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            &format!("locale_ip_nonlan_{}", loc.code()),
            || {
                view_direct_ip_modal(
                    loc,
                    "203.0.113.42",
                    false,
                    true,
                    false,
                    None,
                    |_| (),
                    |_| (),
                    (),
                    (),
                )
            },
        );
        assert!(
            surf_ip_pub.count_primary_blue_rows() >= 28,
            "locale {} Direct-IP non-LAN modal Connect button crushed",
            loc.code()
        );
    }
}

/// Renders the 5 continuous v0.2.0 website & AppStream showcase PNGs when
/// `THROWBEAM_UI_PREVIEW_DIR` is set, while asserting partial-damage equivalence,
/// unbled squircle corners, zero right-margin overflow, and crisp modal geometry
/// on every CI test run.
#[test]
fn test_headless_tiny_skia_v02_showcase_continuity() {
    let preview_dir = std::env::var_os("THROWBEAM_UI_PREVIEW_DIR").map(std::path::PathBuf::from);
    let preview_ref = preview_dir.as_deref();
    let theme = throwbeam_theme();

    let devices = vec![
        make_dev("AA:11", "Living Room", "AppleTV14,1", 55, false),
        make_audio_speaker("BB:22", "Kitchen Speaker", "AudioAccessory5,1", 56, false),
        make_dev("CC:33", "Bedroom TV", "AppleTV11,1", 57, false),
        make_dev("DD:44", "Office 4K TV", "SmartTV1,1", 58, true),
    ];

    let mut snap_streaming = InspectorSnapshot {
        meta_generation: 1,
        phase: SessionPhase::Streaming,
        active_device_id: Some("AA:11".to_string()),
        target_name: "Living Room".to_string(),
        active_mode: CaptureModeChoice::PrimaryMonitor,
        quality_preset: StreamQualityPreset::Auto,
        current_bitrate_bps: 14_000_000,
        target_bitrate_bps: 14_000_000,
        abr_congestion_level: CongestionLevel::None,
        abr_adjustments_count: 0,
        audio_only: false,
        backend: Some(LinuxCodecBackend::VaApiHardware),
        encoder_label: "Intel iHD VA-API".to_string(),
        video_cipher: Some(MirrorCipherMode::HapDataStreamChaCha),
        auth_mode: Some(SessionAuthMode::VerifiedEd25519),
        timing_mode: Some(TimingMode::Ntp),
        timing_protocol: Some(TimingProtocol::Ntp),
        timing_fallback_reason: None,
        clock_id: 0,
        fps: 60,
        audio_format: Some(RealtimeAudioFormat::Alac48kHz16BitStereo),
        audio_gain_boost: false,
        audio_label: "ThrowBeam (Living Room)".to_string(),
        ..Default::default()
    };
    snap_streaming.telemetry.capture_is_dmabuf = true;
    snap_streaming.telemetry.canvas_width = 1920;
    snap_streaming.telemetry.canvas_height = 1080;
    snap_streaming.telemetry.avg_encode_latency_us = 4210;
    snap_streaming.telemetry.video_frames_sent = 3600;
    snap_streaming.telemetry.video_bytes_sent = 28_500_000;
    snap_streaming.telemetry.audio_packets_sent = 7500;
    snap_streaming.telemetry.audio_active_links = 2;
    snap_streaming.telemetry.audio_peak_level_permille = 680;
    snap_streaming.telemetry.wifi_signal_dbm = -44;
    snap_streaming.telemetry.wifi_link_quality = 66;
    snap_streaming.telemetry.feedback_heartbeats_sent = 30;

    let mut snap_audio_only = InspectorSnapshot {
        meta_generation: 2,
        phase: SessionPhase::Streaming,
        active_device_id: Some("BB:22".to_string()),
        target_name: "Kitchen Speaker".to_string(),
        active_mode: CaptureModeChoice::AudioOnly,
        quality_preset: StreamQualityPreset::Auto,
        current_bitrate_bps: 0,
        target_bitrate_bps: 0,
        abr_congestion_level: CongestionLevel::None,
        abr_adjustments_count: 0,
        audio_only: true,
        backend: None,
        encoder_label: "Audio Only".to_string(),
        video_cipher: None,
        auth_mode: Some(SessionAuthMode::VerifiedEd25519),
        timing_mode: Some(TimingMode::Ntp),
        timing_protocol: Some(TimingProtocol::Ntp),
        timing_fallback_reason: None,
        clock_id: 0,
        fps: 0,
        audio_format: Some(RealtimeAudioFormat::Alac44kHz16BitStereo),
        audio_gain_boost: false,
        audio_label: "ThrowBeam (Kitchen Speaker)".to_string(),
        now_playing_line: Some("Hans Zimmer — Time".to_string()),
        ..Default::default()
    };
    snap_audio_only.telemetry.audio_packets_sent = 9420;
    snap_audio_only.telemetry.audio_active_links = 1;
    snap_audio_only.telemetry.audio_peak_level_permille = 540;
    snap_audio_only.telemetry.wifi_signal_dbm = -51;
    snap_audio_only.telemetry.wifi_link_quality = 61;
    snap_audio_only.telemetry.feedback_heartbeats_sent = 42;

    let snap_idle = InspectorSnapshot::default();

    let sheet_glass_rgb = (
        (AP_SHEET_GLASS.r * 255.0).round() as i16,
        (AP_SHEET_GLASS.g * 255.0).round() as i16,
        (AP_SHEET_GLASS.b * 255.0).round() as i16,
    );
    let assert_squircle_corners_unbled = |buf: &[u32], width: usize, label: &str| {
        for (x, y) in [
            (36usize, 34usize),
            (38, 35),
            (35, 38),
            (81, 34),
            (79, 35),
            (36, 79),
            (81, 79),
            (79, 78),
        ] {
            let px = buf[y * width + x];
            let r = ((px >> 16) & 0xFF) as i16;
            let g = ((px >> 8) & 0xFF) as i16;
            let b = (px & 0xFF) as i16;
            let diff = (r - sheet_glass_rgb.0)
                .abs()
                .max((g - sheet_glass_rgb.1).abs())
                .max((b - sheet_glass_rgb.2).abs());
            assert!(
                diff <= 3,
                "{label}: squircle corner bled at ({x}, {y}): got RGB({r},{g},{b}), expected AP_SHEET_GLASS RGB{sheet_glass_rgb:?}"
            );
        }
    };

    // 1. showcase_control_sheet_streaming.png (476x720) — Living Room, Mirror, Auto, 48% unmuted, NTP Locked
    {
        let mut surf = HeadlessWaylandSurface::new(476, 720, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "showcase_streaming",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_streaming,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.48,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf.buffer, 476, "showcase_control_sheet_streaming");
        surf.maybe_save_png(preview_ref, "showcase_control_sheet_streaming.png");
    }

    // 2. showcase_control_sheet_audio_only.png (476x708) — Kitchen Speaker, Audio, Now Playing, 62% unmuted, NTP Locked
    {
        let mut surf = HeadlessWaylandSurface::new(476, 708, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "showcase_audio_only",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_audio_only,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::AudioOnly,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.62,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf.buffer, 476, "showcase_control_sheet_audio_only");
        for y in 704..708usize {
            for x in 0..476usize {
                let px = surf.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 28,
                    "showcase audio-only bottom clipped at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        surf.maybe_save_png(preview_ref, "showcase_control_sheet_audio_only.png");
    }

    // 3. showcase_control_sheet_idle.png (476x680) — Idle, Mirror, Auto, 48% unmuted, "4 receivers available"
    {
        let mut surf = HeadlessWaylandSurface::new(476, 680, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "showcase_idle",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_idle,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &[],
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.48,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf.buffer, 476, "showcase_control_sheet_idle");
        surf.maybe_save_png(preview_ref, "showcase_control_sheet_idle.png");
    }

    // 4. showcase_diagnostics_drawer.png (476x1240) — Exact same Living Room stream expanded, Verified Ed25519, 48% unmuted, NTP Locked, Preferences + Paired Receivers
    {
        let paired_showcase = [PairedReceiverEntry {
            device_id: "AA:11".to_string(),
            endpoint_alias: "192.168.1.55:7000".to_string(),
            display_name: "Living Room".to_string(),
        }];
        let mut surf = HeadlessWaylandSurface::new(476, 1240, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "showcase_diagnostics",
            || {
                view_inspector(InspectorViewProps {
                    locale: Locale::En,
                    snapshot: &snap_streaming,
                    tray_available: true,
                    discovered_devices: &devices,
                    paired_receivers: &paired_showcase,
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    quality_preset: StreamQualityPreset::Auto,
                    volume_level: 0.48,
                    volume_muted: false,
                    diagnostics_expanded: true,
                    doctor_copy_status: None,
                    autostart_enabled: true,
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
                })
            },
        );
        assert_squircle_corners_unbled(&surf.buffer, 476, "showcase_diagnostics_drawer");
        for y in 20..1220usize {
            for x in 468..476usize {
                let px = surf.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "showcase diagnostics right margin overflowed at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        for y in 1236..1240usize {
            for x in 0..476usize {
                let px = surf.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 28,
                    "showcase diagnostics bottom clipped at ({x}, {y}): pixel=0x{px:08X} (r={r})"
                );
            }
        }
        surf.maybe_save_png(preview_ref, "showcase_diagnostics_drawer.png");
    }

    // 5. showcase_pin_modal.png (448x276) — "Living Room", "3939"
    {
        let mut surf = HeadlessWaylandSurface::new(448, 276, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            "showcase_pin_modal",
            || view_pin_modal(Locale::En, "Living Room", "3939", None, |_| (), (), ()),
        );
        assert!(
            surf.count_primary_blue_rows() >= 28,
            "showcase PIN OK button must render at full >=28px capsule height"
        );
        surf.maybe_save_png(preview_ref, "showcase_pin_modal.png");
    }
}
