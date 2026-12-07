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
use throwbeam_core::{
    AirPlayFeatures, AirPlayStatusFlags, DiscoveredDevice, DiscoverySource, MirrorCipherMode,
    RealtimeAudioFormat, TimingMode,
};
use throwbeam_linux::LinuxCodecBackend;

use crate::dialogs::{view_direct_ip_modal, view_pin_modal};
use crate::engine::{InspectorSnapshot, SessionPhase};
use crate::i18n::Locale;
use crate::inspector::{
    throwbeam_theme, view_inspector, InspectorViewProps, AP_BG_BACKDROP, AP_SHEET_GLASS,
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

#[test]
fn test_headless_tiny_skia_rasterization_and_partial_damage_equivalence() {
    let preview_dir = std::env::var_os("THROWBEAM_UI_PREVIEW_DIR").map(std::path::PathBuf::from);
    let preview_ref = preview_dir.as_deref();
    let theme = throwbeam_theme();

    let devices = vec![
        make_dev("AA:11", "Living Room", "AppleTV14,1", 55, false),
        make_dev("BB:22", "Kitchen", "AudioAccessory5,1", 56, false),
        make_dev("CC:33", "Bedroom TV", "AppleTV11,1", 57, false),
        make_dev("DD:44", "Office 4K TV", "SmartTV1,1", 58, true),
    ];

    let mut snap_live = InspectorSnapshot {
        meta_generation: 1,
        phase: SessionPhase::Streaming,
        active_device_id: Some("AA:11".to_string()),
        target_name: "Living Room".to_string(),
        active_mode: CaptureModeChoice::PrimaryMonitor,
        backend: Some(LinuxCodecBackend::VaApiHardware),
        encoder_label: "Intel iHD VA-API".to_string(),
        video_cipher: Some(MirrorCipherMode::HapDataStreamChaCha),
        timing_mode: Some(TimingMode::PtpConfirmed),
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

    // 1. Streaming sheet
    {
        let mut surf = HeadlessWaylandSurface::new(476, 680, 1.0, AP_BG_BACKDROP);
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
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    volume_level: 0.48,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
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
        let mut surf = HeadlessWaylandSurface::new(476, 640, 1.0, AP_BG_BACKDROP);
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
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    volume_level: 0.72,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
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
        let mut surf_empty = HeadlessWaylandSurface::new(476, 520, 1.0, AP_BG_BACKDROP);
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
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    volume_level: 0.72,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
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

        let mut surf_err = HeadlessWaylandSurface::new(476, 640, 1.0, AP_BG_BACKDROP);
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
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    volume_level: 0.72,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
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
    }

    // 3. Long receiver name overflow attack (46 chars + unbroken hostname)
    {
        let mut surf = HeadlessWaylandSurface::new(476, 680, 1.0, AP_BG_BACKDROP);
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
                    preferred_mode: CaptureModeChoice::SingleWindow,
                    volume_level: 0.65,
                    volume_muted: false,
                    diagnostics_expanded: false,
                    doctor_copy_status: None,
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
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

    // 4. Expanded diagnostics + modals + narrow min-width (408px)
    {
        let mut surf = HeadlessWaylandSurface::new(476, 860, 1.0, AP_BG_BACKDROP);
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
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    volume_level: 0.0,
                    volume_muted: true,
                    diagnostics_expanded: true,
                    doctor_copy_status: Some("Copied diagnostic report to clipboard."),
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
                    on_stop: (),
                    on_refresh_discovery: (),
                    on_open_direct_ip: (),
                    on_copy_doctor: (),
                    on_quit: (),
                })
            },
        );
        // Verify right-edge scrollbar thumb is subtle/recessed at rest (never bright AP_SHEET_BORDER)
        for y in 20..840usize {
            for x in 468..476usize {
                let px = surf.buffer[y * 476 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "idle scrollbar rail was too bright at ({x}, {y}): pixel=0x{px:08X} (r={r})"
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
            || view_direct_ip_modal(Locale::En, "192.0.2.55", false, None, |_| (), (), ()),
        );
        assert!(
            surf_ip.count_primary_blue_rows() >= 28,
            "Direct-IP Connect button must render at full >=28px capsule height"
        );
        surf_ip.maybe_save_png(preview_ref, "06_direct_ip_modal.png");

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
                    "192.0.2.62",
                    false,
                    Some(
                        "Studio-Laptop is a desktop receiver (unsupported as a ThrowBeam display target).",
                    ),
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

        let mut surf_min = HeadlessWaylandSurface::new(408, 860, 1.0, AP_BG_BACKDROP);
        let mut s_min = snap_live.clone();
        s_min.active_mode = CaptureModeChoice::SingleWindow;
        s_min.timing_mode = Some(TimingMode::Ptp);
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
                    preferred_mode: CaptureModeChoice::SingleWindow,
                    volume_level: 0.55,
                    volume_muted: false,
                    diagnostics_expanded: true,
                    doctor_copy_status: None,
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
                    on_stop: (),
                    on_refresh_discovery: (),
                    on_open_direct_ip: (),
                    on_copy_doctor: (),
                    on_quit: (),
                })
            },
        );
        // Verify right outer backdrop margin & unhovered scrollbar (x = 398..408) have zero overflowing text or bright bar
        for y in 520..820usize {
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

    // 5. Partial-damage stress loop across scale_factor = 1.0, 1.25 (fractional!), and 2.0 (HiDPI!)
    for scale in [1.0_f32, 1.25_f32, 2.0_f32] {
        let mut surf = HeadlessWaylandSurface::new(476, 640, scale, AP_BG_BACKDROP);
        let mut cur_snap = snap_live.clone();
        let mut cur_vol = 0.72_f32;
        let mut cur_muted = false;
        let mut cur_expanded = false;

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
                    preferred_mode: CaptureModeChoice::PrimaryMonitor,
                    volume_level: cur_vol,
                    volume_muted: cur_muted,
                    diagnostics_expanded: cur_expanded,
                    doctor_copy_status: None,
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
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
            if step == 5 {
                cur_vol = 0.35;
            } else if step == 6 {
                cur_vol = 0.0;
                cur_muted = true;
            } else if step == 7 {
                cur_vol = 1.0;
                cur_muted = false;
            } else if step == 12 {
                cur_expanded = true;
            } else if step == 15 {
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
                        preferred_mode: CaptureModeChoice::PrimaryMonitor,
                        volume_level: cur_vol,
                        volume_muted: cur_muted,
                        diagnostics_expanded: cur_expanded,
                        doctor_copy_status: None,
                        on_select_mode: |_| (),
                        on_cast_mode: |_, _| (),
                        on_volume_changed: |_| (),
                        on_toggle_mute: (),
                        on_max_volume: (),
                        on_toggle_diagnostics: (),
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
        make_dev("DD:44", "Office 4K TV", "SmartTV1,1", 58, true),
    ];

    let mut snap_live = InspectorSnapshot {
        meta_generation: 1,
        phase: SessionPhase::Streaming,
        active_device_id: Some("AA:11".to_string()),
        target_name: "Living Room".to_string(),
        active_mode: CaptureModeChoice::SingleWindow,
        backend: Some(LinuxCodecBackend::VaApiHardware),
        encoder_label: "Intel iHD VA-API".to_string(),
        video_cipher: Some(MirrorCipherMode::HapDataStreamChaCha),
        timing_mode: Some(TimingMode::PtpConfirmed),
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

    for &loc in Locale::all() {
        let mut surf = HeadlessWaylandSurface::new(408, 860, 1.0, AP_BG_BACKDROP);
        surf.step_and_verify_damage(
            &[],
            mouse::Cursor::Unavailable,
            &theme,
            &format!("locale_sheet_{}", loc.code()),
            || {
                view_inspector(InspectorViewProps {
                    locale: loc,
                    snapshot: &snap_live,
                    tray_available: true,
                    discovered_devices: &devices,
                    preferred_mode: CaptureModeChoice::SingleWindow,
                    volume_level: 0.60,
                    volume_muted: false,
                    diagnostics_expanded: true,
                    doctor_copy_status: Some(loc.doctor_copy_copied()),
                    on_select_mode: |_| (),
                    on_cast_mode: |_, _| (),
                    on_volume_changed: |_| (),
                    on_toggle_mute: (),
                    on_max_volume: (),
                    on_toggle_diagnostics: (),
                    on_stop: (),
                    on_refresh_discovery: (),
                    on_open_direct_ip: (),
                    on_copy_doctor: (),
                    on_quit: (),
                })
            },
        );
        // Right outer backdrop margin (x = 398..408) must stay free of text overflow
        for y in 20..820usize {
            for x in 398..408usize {
                let px = surf.buffer[y * 408 + x];
                let r = ((px >> 16) & 0xFF) as u8;
                assert!(
                    r < 42,
                    "locale {} overflowed right margin at ({x}, {y}): pixel=0x{px:08X} (r={r})",
                    loc.code()
                );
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
            || view_direct_ip_modal(loc, "192.0.2.55", false, Some(&macos_err), |_| (), (), ()),
        );
        assert!(
            surf_ip.count_primary_blue_rows() >= 28,
            "locale {} Direct-IP modal Connect button crushed",
            loc.code()
        );
    }
}
