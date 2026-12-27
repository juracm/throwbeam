// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! ThrowBeam CLI (`throwbeam-cli`): unified async wireless display discovery, HomeKit HAP
//! pairing, synthetic H.264/ALAC test-pattern diagnostics, and zero-copy Wayland/PipeWire
//! screen & per-application audio casting.
//!
//! # Architecture
//!
//! All network-facing subcommands (`discover`, `pair`, `test-pattern`, and `cast`) execute on
//! Tokio over the pure `sans-I/O` [`throwbeam_core::AirPlay2Session`] state machine driven by
//! [`throwbeam_core::TokioAirPlay2Client`], ensuring uniform UFW `TimingUdp` hole-punching,
//! automatic `3.5 s` `NTP -> PTP` fallback, `15 s` PIN-pause-aware handshake budgets, and
//! graceful Dual `TEARDOWN` without legacy blocking `std::net` wrappers.
//!
//! # Safety Policy
//!
//! This binary crate strictly enforces `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`,
//! and non-test `#![deny(clippy::expect_used)]`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![cfg_attr(not(test), deny(clippy::expect_used))]

use std::env;
use std::future::Future;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use throwbeam_core::{
    best_effort_teardown, build_synthetic_h264_test_frame, can_fallback_to_ntp,
    can_fallback_to_ptp, classify_direct_ip, discover_receivers_async, is_handshake_timeout_error,
    is_identity_verification_mismatch_error, probe_direct_ip_async_with_policy,
    recommended_auth_strategy_with_policy, retain_supported_receivers, validate_direct_ip_target,
    AdaptiveBitrateSample, AirPlay2Auth, AirPlay2Session, AirPlay2SessionConfig, AirPlayFeatures,
    AudioFormat, AudioFrame, AudioIsolationTarget, CaptureTargetMode, ClientStepWake, CoreError,
    CredentialVault, DemoLoopbackReceiver, DeviceCredential, DirectIpScope, DiscoveredDevice,
    HandshakeBudget, HandshakeTimeouts, MirrorCipherMode, NowPlayingMetadata, OsRng, ReceiverKind,
    SansIoProtocol, SessionAuthMode, SessionEvent, SessionStreamMode, SinkTransportStats,
    StereoTestToneGenerator, StreamQualityPreset, SyntheticPatternStyle, TimingFallbackReason,
    TimingMode, TimingProtocol, TimingProtocolPreference, TokioAirPlay2Client, ALAC_FRAME_SAMPLES,
    DEFAULT_AIRPLAY_PORT, MIME_IMAGE_PNG, OUTER_CONNECTING_HANDSHAKE_TIMEOUT,
};
use throwbeam_linux::{
    collect_doctor_report, discover_avahi_receivers, harden_process_runtime, list_audio_targets,
    probe_linux_h264_backends, DoctorReport, EncoderPreference, LinuxCastPipeline,
    LinuxCastPipelineConfig, LinuxCastPipelineOptions, MonotonicClockBase, MprisWatcher,
    NowPlayingUpdate, ScreenLockEvent, ScreenLockMonitor, SessionInhibitGuard,
    StandaloneAudioCaptureConfig, WifiLinkMetrics, DEFAULT_INHIBIT_REASON,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Discover {
        timeout_ms: u64,
        direct_ip: Option<String>,
        parse_features: Option<String>,
        json_output: bool,
        allow_non_lan: bool,
    },
    Pair {
        target: Option<String>,
        pin: Option<String>,
        transient: bool,
        cred_file: Option<String>,
        allow_non_lan: bool,
    },
    Unpair {
        target: String,
        cred_file: Option<String>,
    },
    TestPattern {
        target: Option<String>,
        demo_sink: bool,
        duration_secs: u64,
        fps: u32,
        width: u32,
        height: u32,
        pattern: String,
        audio: String,
        pin: Option<String>,
        transient: bool,
        require_paired: bool,
        allow_non_lan: bool,
        cred_file: Option<String>,
        tv_boost: bool,
    },
    Cast {
        target: Option<String>,
        demo_sink: bool,
        capture_mode: CaptureTargetMode,
        audio_app: Option<String>,
        fps: u32,
        quality: StreamQualityPreset,
        audio_only: bool,
        encoder: EncoderPreference,
        duration_secs: Option<u64>,
        pin: Option<String>,
        transient: bool,
        require_paired: bool,
        allow_non_lan: bool,
        no_metadata: bool,
        allow_cast_while_locked: bool,
        cred_file: Option<String>,
        no_restore_token: bool,
        tv_boost: bool,
    },
    AudioTargets,
    Doctor {
        bundle: bool,
        json_output: bool,
    },
    Version,
    Help,
}

pub fn parse_cli_args(args: &[String]) -> Result<CliCommand, String> {
    if args.is_empty() {
        return Ok(CliCommand::Help);
    }

    match args[0].as_str() {
        "discover" => {
            let mut timeout_ms = 2500u64;
            let mut direct_ip = None;
            let mut parse_features = None;
            let mut json_output = false;
            let mut allow_non_lan = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--timeout-ms" | "-t" => {
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            "--timeout-ms requires a millisecond value".to_string()
                        })?;
                        timeout_ms = val
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --timeout-ms '{val}': {e}"))?;
                    }
                    "--direct-ip" | "-d" => {
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            "--direct-ip requires an <IP[:PORT]> value".to_string()
                        })?;
                        direct_ip = Some(val.clone());
                    }
                    "--features" | "-f" => {
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            "--features requires a feature bitmask string".to_string()
                        })?;
                        parse_features = Some(val.clone());
                    }
                    "--json" | "-j" => {
                        json_output = true;
                    }
                    "--allow-non-lan" => {
                        allow_non_lan = true;
                    }
                    "--help" | "-h" => {
                        return Ok(CliCommand::Help);
                    }
                    other => {
                        return Err(format!("unknown argument for 'discover': '{other}'"));
                    }
                }
                i += 1;
            }

            Ok(CliCommand::Discover {
                timeout_ms,
                direct_ip,
                parse_features,
                json_output,
                allow_non_lan,
            })
        }
        "pair" => {
            let mut target = None;
            let mut pin = None;
            let mut transient = false;
            let mut cred_file = None;
            let mut allow_non_lan = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" | "-t" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--target requires <IP[:PORT]>".to_string())?;
                        target = Some(val.clone());
                    }
                    "--pin" | "-p" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--pin requires a 4-digit PIN".to_string())?;
                        pin = Some(val.clone());
                    }
                    "--transient" => {
                        transient = true;
                    }
                    "--allow-non-lan" => {
                        allow_non_lan = true;
                    }
                    "--cred-file" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--cred-file requires a file path".to_string())?;
                        cred_file = Some(val.clone());
                    }
                    "--help" | "-h" => return Ok(CliCommand::Help),
                    other => return Err(format!("unknown argument for 'pair': '{other}'")),
                }
                i += 1;
            }

            Ok(CliCommand::Pair {
                target,
                pin,
                transient,
                cred_file,
                allow_non_lan,
            })
        }
        "unpair" => {
            let mut target: Option<String> = None;
            let mut cred_file = None;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" | "-t" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--target requires <target|device-id>".to_string())?;
                        target = Some(val.clone());
                    }
                    "--cred-file" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--cred-file requires a file path".to_string())?;
                        cred_file = Some(val.clone());
                    }
                    "--help" | "-h" => return Ok(CliCommand::Help),
                    other if other.starts_with('-') => {
                        return Err(format!("unknown argument for 'unpair': '{other}'"));
                    }
                    positional => {
                        if target.is_some() {
                            return Err(format!(
                                "unexpected extra argument for 'unpair': '{positional}'"
                            ));
                        }
                        target = Some(positional.to_string());
                    }
                }
                i += 1;
            }

            let target = target
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    "unpair requires <target|device-id> (e.g. AA:BB:CC:DD:EE:01 or 192.168.1.50:7000)"
                        .to_string()
                })?;

            Ok(CliCommand::Unpair { target, cred_file })
        }
        "test-pattern" => {
            let mut target = None;
            let mut demo_sink = false;
            let mut duration_secs = 10u64;
            let mut fps = 15u32;
            let mut width = 320u32;
            let mut height = 192u32;
            let mut pattern = "color-bars".to_string();
            let mut audio = "tone".to_string();
            let mut pin = None;
            let mut transient = false;
            let mut require_paired = false;
            let mut allow_non_lan = false;
            let mut cred_file = None;
            let mut tv_boost = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" | "-t" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--target requires <IP[:PORT]>".to_string())?;
                        target = Some(val.clone());
                    }
                    "--demo-sink" => {
                        demo_sink = true;
                    }
                    "--duration-secs" | "-d" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--duration-secs requires seconds".to_string())?;
                        duration_secs = val
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --duration-secs '{val}': {e}"))?;
                    }
                    "--fps" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--fps requires an integer".to_string())?;
                        fps = val
                            .parse::<u32>()
                            .map_err(|e| format!("invalid --fps '{val}': {e}"))?
                            .clamp(1, 60);
                    }
                    "--width" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--width requires pixels".to_string())?;
                        width = val
                            .parse::<u32>()
                            .map_err(|e| format!("invalid --width '{val}': {e}"))?
                            .clamp(16, 1920);
                    }
                    "--height" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--height requires pixels".to_string())?;
                        height = val
                            .parse::<u32>()
                            .map_err(|e| format!("invalid --height '{val}': {e}"))?
                            .clamp(16, 1080);
                    }
                    "--pattern" => {
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            "--pattern requires 'color-bars' or 'gray'".to_string()
                        })?;
                        pattern = val.clone();
                    }
                    "--audio" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--audio requires 'tone' or 'none'".to_string())?;
                        let normalized = val.to_ascii_lowercase();
                        if normalized != "tone" && normalized != "none" {
                            return Err(format!(
                                "invalid --audio '{val}': expected 'tone' or 'none'"
                            ));
                        }
                        audio = normalized;
                    }
                    "--pin" | "-p" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--pin requires a 4-digit PIN".to_string())?;
                        pin = Some(val.clone());
                    }
                    "--transient" => {
                        transient = true;
                    }
                    "--require-paired" => {
                        require_paired = true;
                    }
                    "--allow-non-lan" => {
                        allow_non_lan = true;
                    }
                    "--cred-file" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--cred-file requires a file path".to_string())?;
                        cred_file = Some(val.clone());
                    }
                    "--tv-boost" => {
                        tv_boost = true;
                    }
                    "--help" | "-h" => return Ok(CliCommand::Help),
                    other => return Err(format!("unknown argument for 'test-pattern': '{other}'")),
                }
                i += 1;
            }

            if require_paired && transient {
                return Err("--require-paired cannot be combined with --transient".to_string());
            }

            Ok(CliCommand::TestPattern {
                target,
                demo_sink,
                duration_secs,
                fps,
                width,
                height,
                pattern,
                audio,
                pin,
                transient,
                require_paired,
                allow_non_lan,
                cred_file,
                tv_boost,
            })
        }
        "cast" => {
            let mut target = None;
            let mut demo_sink = false;
            let mut capture_mode = CaptureTargetMode::PrimaryMonitor { connector: None };
            let mut audio_app = None;
            let mut fps = 60u32;
            let mut fps_explicit = false;
            let mut quality = StreamQualityPreset::Auto;
            let mut audio_only = false;
            let mut encoder = EncoderPreference::Auto;
            let mut duration_secs = None;
            let mut pin = None;
            let mut transient = false;
            let mut require_paired = false;
            let mut allow_non_lan = false;
            let mut no_metadata = false;
            let mut allow_cast_while_locked = false;
            let mut cred_file = None;
            let mut no_restore_token = false;
            let mut tv_boost = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" | "-t" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--target requires <IP[:PORT]>".to_string())?;
                        target = Some(val.clone());
                    }
                    "--monitor" => {
                        capture_mode = CaptureTargetMode::PrimaryMonitor { connector: None };
                    }
                    "--window" => {
                        capture_mode = CaptureTargetMode::SingleWindow {
                            window_id: 0,
                            app_id: None,
                            title_hint: None,
                            isolate_app_audio: false,
                        };
                    }
                    "--virtual" => {
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            "--virtual requires <WxH> or <WxH@Hz> (e.g. 1920x1080@60)".to_string()
                        })?;
                        capture_mode = parse_virtual_display_spec(val)?;
                    }
                    "--audio-app" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--audio-app requires <name|pid|none>".to_string())?;
                        audio_app = Some(val.clone());
                    }
                    "--fps" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--fps requires an integer".to_string())?;
                        fps = val
                            .parse::<u32>()
                            .map_err(|e| format!("invalid --fps '{val}': {e}"))?
                            .clamp(1, 60);
                        fps_explicit = true;
                    }
                    "--quality" | "-q" => {
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            "--quality requires one of: auto, 1080p60, 1080p30, 720p60".to_string()
                        })?;
                        quality = val
                            .parse::<StreamQualityPreset>()
                            .map_err(|e| format!("invalid --quality '{val}': {e}"))?;
                    }
                    "--audio-only" => {
                        audio_only = true;
                    }
                    "--encoder" => {
                        i += 1;
                        let val = args.get(i).ok_or_else(|| {
                            "--encoder requires 'auto', 'vaapi', 'nvenc', 'openh264', or 'x264'"
                                .to_string()
                        })?;
                        encoder = match val.to_ascii_lowercase().as_str() {
                            "auto" => EncoderPreference::Auto,
                            "vaapi" => EncoderPreference::VaApi,
                            "openh264" => EncoderPreference::OpenH264,
                            "x264" | "libx264" => EncoderPreference::X264,
                            "nvenc" => EncoderPreference::Nvenc,
                            _ => {
                                return Err(format!(
                                    "invalid --encoder '{val}': expected auto|vaapi|nvenc|openh264|x264"
                                ));
                            }
                        };
                    }
                    "--duration-secs" | "-d" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--duration-secs requires seconds".to_string())?;
                        let secs = val
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --duration-secs '{val}': {e}"))?;
                        duration_secs = Some(secs.max(1));
                    }
                    "--pin" | "-p" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--pin requires a 4-digit PIN".to_string())?;
                        pin = Some(val.clone());
                    }
                    "--transient" => {
                        transient = true;
                    }
                    "--require-paired" => {
                        require_paired = true;
                    }
                    "--allow-non-lan" => {
                        allow_non_lan = true;
                    }
                    "--no-metadata" => {
                        no_metadata = true;
                    }
                    "--allow-cast-while-locked" => {
                        allow_cast_while_locked = true;
                    }
                    "--cred-file" => {
                        i += 1;
                        let val = args
                            .get(i)
                            .ok_or_else(|| "--cred-file requires a file path".to_string())?;
                        cred_file = Some(val.clone());
                    }
                    "--no-restore-token" => {
                        no_restore_token = true;
                    }
                    "--demo-sink" => {
                        demo_sink = true;
                    }
                    "--tv-boost" => {
                        tv_boost = true;
                    }
                    "--help" | "-h" => return Ok(CliCommand::Help),
                    other => return Err(format!("unknown argument for 'cast': '{other}'")),
                }
                i += 1;
            }

            if !fps_explicit {
                fps = quality.target_fps();
            }
            if audio_only && parse_audio_app_selector(audio_app.as_deref()).is_none() {
                return Err("--audio-only cannot be combined with '--audio-app none'".to_string());
            }
            if require_paired && transient {
                return Err("--require-paired cannot be combined with --transient".to_string());
            }

            Ok(CliCommand::Cast {
                target,
                demo_sink,
                capture_mode,
                audio_app,
                fps,
                quality,
                audio_only,
                encoder,
                duration_secs,
                pin,
                transient,
                require_paired,
                allow_non_lan,
                no_metadata,
                allow_cast_while_locked,
                cred_file,
                no_restore_token,
                tv_boost,
            })
        }
        "audio-targets" => Ok(CliCommand::AudioTargets),
        "doctor" => {
            let mut bundle = false;
            let mut json_output = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--bundle" | "-b" => bundle = true,
                    "--json" | "-j" => json_output = true,
                    "--help" | "-h" => return Ok(CliCommand::Help),
                    other => return Err(format!("unknown argument for 'doctor': '{other}'")),
                }
                i += 1;
            }
            Ok(CliCommand::Doctor {
                bundle,
                json_output,
            })
        }
        "--version" | "-V" => Ok(CliCommand::Version),
        "--help" | "-h" | "help" => Ok(CliCommand::Help),
        other => Err(format!(
            "unknown subcommand '{other}'. Run 'throwbeam-cli --help'"
        )),
    }
}

fn format_discovered_devices_json(devices: &[DiscoveredDevice]) -> serde_json::Result<String> {
    let mut entries = Vec::with_capacity(devices.len());
    for device in devices {
        let mut val = serde_json::to_value(device)?;
        if let serde_json::Value::Object(ref mut map) = val {
            map.insert(
                "receiver_kind".to_string(),
                serde_json::to_value(device.receiver_kind())?,
            );
            map.insert(
                "audio_only".to_string(),
                serde_json::Value::Bool(device.is_audio_only()),
            );
        }
        entries.push(val);
    }
    serde_json::to_string_pretty(&entries)
}

pub fn format_discovered_devices_table(devices: &[DiscoveredDevice]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<19} {:<24} {:<14} {:<21} {:<18} {:<16} {:<8} {:<8} {:<6} {:<10}\n",
        "DEVICE ID",
        "NAME",
        "MODEL",
        "ENDPOINT",
        "FEATURES (64-BIT)",
        "CAPABILITY",
        "MIRROR",
        "HAP-SRP",
        "PTP",
        "SOURCE"
    ));
    out.push_str(&"-".repeat(153));
    out.push('\n');

    for d in devices {
        let endpoint = format!("{}:{}", d.ip, d.port);
        let feat_hex = format!("0x{:016X}", d.features.bits());
        let capability = match d.receiver_kind() {
            ReceiverKind::DisplayAndAudio => "Display + Audio",
            ReceiverKind::AudioOnly => "[Audio Only]",
            ReceiverKind::Unsupported => "Unsupported",
        };
        let mirror = if d.is_supported_screen_receiver() {
            "yes"
        } else {
            "no"
        };
        let hap = if d.supports_coreutils_pairing() {
            "yes"
        } else {
            "no"
        };
        let ptp = if d.features.supports_ptp() {
            "yes"
        } else {
            "no"
        };
        let src = match d.discovery_source {
            throwbeam_core::DiscoverySource::MdnsMulticast => "mDNS",
            throwbeam_core::DiscoverySource::DirectIpGetInfo => "Direct-IP",
        };
        out.push_str(&format!(
            "{:<19} {:<24} {:<14} {:<21} {:<18} {:<16} {:<8} {:<8} {:<6} {:<10}\n",
            d.id, d.name, d.model, endpoint, feat_hex, capability, mirror, hap, ptp, src
        ));
    }

    if devices.is_empty() {
        out.push_str(
            "No receivers discovered via mDNS or Avahi. Tip: In hotels/offices blocking multicast, use --direct-ip <IP[:PORT]>.\n",
        );
    }
    out
}

fn cli_version_line() -> String {
    format!("ThrowBeam CLI v{}", env!("CARGO_PKG_VERSION"))
}

fn cli_help_text() -> String {
    format!(
        "\
ThrowBeam CLI (throwbeam-core v{}) — Wireless Display & Lossless Audio Engine

USAGE:
    throwbeam-cli <SUBCOMMAND> [OPTIONS]
    throwbeam-cli [-h | --help | -V | --version]

GLOBAL OPTIONS:
    -h, --help                Print help information and exit
    -V, --version             Print version information and exit

SUBCOMMANDS:
    discover        Discover compatible wireless display and audio-only receivers via mDNS
                    or Direct-IP Travel Mode (unicast GET /info binary plist fallback)
    pair            Run HomeKit HAP Pair-Setup (M1-M6 with Tag 0x12 ScreenCapture ACL
                    or transient PIN 3939) and persist Ed25519 credentials
    unpair          Remove stored Ed25519 credentials for a paired receiver
                    (matches device ID, MAC address, or IP/host endpoint)
    test-pattern    Connect via HAP Pair-Verify/Transient, encrypted multi-phase RTSP,
                    unprivileged NTP/PTP TimeAnnounce (0xD4/0xD7), and stream a synthetic H.264
                    streamType=110 test pattern with clean Dual TEARDOWN
    cast            Zero-copy Wayland/PipeWire screen & per-app audio casting via
                    VA-API (renderD128) / NVENC (experimental) / OpenH264 / libx264 pipeline,
                    or portal-free audio-only streaming with MPRIS2 Now Playing support
    audio-targets   List active PipeWire Stream/Output/Audio nodes for --audio-app isolation
    doctor          Collect a privacy-redacted Linux host diagnostic report (--bundle / --json)

DISCOVER OPTIONS:
    -t, --timeout-ms <MS>     mDNS browse duration in milliseconds (default: 2500)
    -d, --direct-ip <ADDR>    Direct-IP Travel Mode unicast GET /info probe (<IP> or <IP:PORT>)
    -f, --features <STR>      Decode and inspect a 64-bit features string (e.g. 0x4A7FDFD5,0x3C177FDE)
    -j, --json                Output discovered receivers as structured JSON
        --allow-non-lan       Allow Direct-IP probe to routable non-LAN/public targets
                              (cloud metadata endpoints remain unconditionally blocked)

CAST OPTIONS:
    -t, --target <IP[:PORT]>     Receiver address (auto-discovers via mDNS if omitted)
        --demo-sink              Run an in-process localhost loopback receiver (no TV required)
        --monitor                Capture full monitor via Wayland ScreenCast portal (default)
        --window                 Capture single application window via Wayland ScreenCast portal
        --virtual <WxH[@Hz]>     Create virtual extended display (e.g. 1920x1080@60)
        --audio-only             Stream lossless audio only (no screen capture or video encoder)
        --audio-app <TARGET>     Per-app audio isolation: <name>, <pid>, or 'none' (default: system mix)
    -q, --quality <PRESET>       Quality preset: 'auto' (default), '1080p60', '1080p30', '720p60'
        --fps <N>                Target frame rate 1..60 (default: 60, or preset FPS)
        --encoder <BACKEND>      Encoder preference: 'auto' (default), 'vaapi', 'nvenc' (experimental), 'openh264', 'x264'
    -d, --duration-secs <N>      Optional stream duration in seconds (default: until Ctrl-C)
        --no-restore-token       Force interactive Wayland portal picker (ignore saved restore_token)
        --no-metadata            Disable MPRIS2 Now Playing metadata/progress/cover-art in audio-only mode
        --allow-cast-while-locked
                                 Keep video casting active when desktop screen locks (default: stop on lock)
        --tv-boost               Apply optional +4.5 dB TV loudness makeup boost (default: pure 0 dB bit-exact)
    -p, --pin <4-DIGIT>          Explicit 4-digit PIN (otherwise triggers on-screen PIN if required)
        --transient              Force transient PIN 3939 pairing (M1-M4, no stored credential)
        --require-paired         Require verified Ed25519 pairing (blocks unverified transient PIN 3939)
        --allow-non-lan          Allow Direct-IP target outside private LAN (cloud metadata still blocked)
        --cred-file <PATH>       Custom credential vault JSON path (default: ~/.config/throwbeam/credentials.json)

PAIR / TEST-PATTERN OPTIONS:
    -t, --target <IP[:PORT]>  Receiver address (auto-discovers via mDNS if omitted)
        --demo-sink           Run an in-process localhost loopback receiver for test-pattern (no TV required)
    -p, --pin <4-DIGIT>       Explicit 4-digit PIN (otherwise triggers on-screen PIN if required)
        --transient           Force transient PIN 3939 pairing (M1-M4, no stored credential)
        --require-paired      Require verified Ed25519 pairing for test-pattern (blocks transient PIN 3939)
        --allow-non-lan       Allow Direct-IP target outside private LAN (cloud metadata still blocked)
        --cred-file <PATH>    Custom credential vault JSON path (default: ~/.config/throwbeam/credentials.json)
    -d, --duration-secs <N>   Test pattern stream duration in seconds (default: 10)
        --fps <N>             Test pattern frame rate 1..60 (default: 15)
        --width <PX>          Test pattern width up to 1920 (default: 320)
        --height <PX>         Test pattern height up to 1080 (default: 192)
        --pattern <STYLE>     Synthetic H.264 pattern: 'color-bars' (default) or 'gray'
        --audio <tone|none>   Audio test stream mode: 'tone' (48/44.1 kHz lossless triad, default) or 'none'
        --tv-boost            Apply optional +4.5 dB TV loudness makeup boost (default: pure 0 dB bit-exact)

UNPAIR OPTIONS:
    <TARGET|DEVICE-ID>        Receiver device ID, MAC address, or IP[:PORT] endpoint to remove
    -t, --target <ID>         Optional explicit flag form of <TARGET|DEVICE-ID>
        --cred-file <PATH>    Custom credential vault JSON path (default: ~/.config/throwbeam/credentials.json)

DOCTOR OPTIONS:
    -b, --bundle              Emit a plain-text, privacy-redacted diagnostic bundle
    -j, --json                Output diagnostics as structured JSON
",
        env!("CARGO_PKG_VERSION")
    )
}

fn print_help() {
    print!("{}", cli_help_text());
}

fn validate_cli_target_device(dev: DiscoveredDevice) -> Result<DiscoveredDevice, String> {
    if dev.is_macos_receiver() {
        return Err(format!(
            "target '{}' ({}:{}, model '{}') is a macOS computer, which is not supported as a ThrowBeam wireless display target",
            dev.name, dev.ip, dev.port, dev.model
        ));
    }
    Ok(dev)
}

fn select_auto_discovered_target(
    devices: Vec<DiscoveredDevice>,
) -> Result<DiscoveredDevice, String> {
    select_auto_discovered_target_for_mode(devices, false)
}

fn select_auto_discovered_target_for_mode(
    devices: Vec<DiscoveredDevice>,
    audio_only: bool,
) -> Result<DiscoveredDevice, String> {
    if audio_only {
        if let Some(speaker) = devices.iter().find(|d| d.is_audio_only()).cloned() {
            return Ok(speaker);
        }
        return devices
            .into_iter()
            .find(DiscoveredDevice::is_supported_audio_receiver)
            .ok_or_else(|| {
                "no supported audio receiver discovered via mDNS (macOS computers are excluded); pass --target <IP[:PORT]>"
                    .to_string()
            });
    }

    if let Some(display) = devices
        .iter()
        .find(|d| d.is_supported_screen_receiver())
        .cloned()
    {
        return Ok(display);
    }
    if let Some(speaker) = devices.into_iter().find(DiscoveredDevice::is_audio_only) {
        return Ok(speaker);
    }
    Err(
        "no supported screen-mirroring or audio receiver discovered via mDNS (macOS computers are excluded); pass --target <IP[:PORT]>"
            .to_string(),
    )
}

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
        || (dst.port == 5000 && src.port == DEFAULT_AIRPLAY_PORT)
        || (!dst.can_screen_mirror() && src.can_screen_mirror() && src.port != 0)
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
/// Matches devices by normalized `id` or `(ip, port)`, preserves richer `features`/`model`/`name`
/// fields, excludes macOS receivers, and returns an error ONLY if both backends fail.
fn combine_cli_discovery_backends(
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

async fn discover_receivers_combined_async(
    timeout: Duration,
) -> Result<Vec<DiscoveredDevice>, String> {
    let (mdns_res, avahi_res) = tokio::join!(
        discover_receivers_async(timeout, None),
        discover_avahi_receivers(timeout),
    );
    combine_cli_discovery_backends(mdns_res, avahi_res)
}

fn parse_direct_ip_literal(addr_str: &str) -> Option<IpAddr> {
    let trimmed = addr_str.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<IpAddr>() {
            return Some(ip);
        }
    }
    None
}

fn format_direct_ip_policy_error(
    addr_str: &str,
    ip: Option<IpAddr>,
    allow_non_lan: bool,
    err: &CoreError,
) -> String {
    let CoreError::InvalidArgument(msg) = err else {
        return format!("{err}");
    };

    if let Some(target_ip) = ip {
        match classify_direct_ip(target_ip) {
            DirectIpScope::CloudMetadata => {
                return format!(
                    "Refusing Direct-IP target '{addr_str}': cloud metadata address '{target_ip}' is unconditionally blocked (cannot be overridden with --allow-non-lan)."
                );
            }
            DirectIpScope::PublicNonLan => {
                let is_special = match target_ip {
                    IpAddr::V4(v4) => v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
                    IpAddr::V6(v6) => {
                        v6.is_unspecified()
                            || v6.is_multicast()
                            || v6.to_ipv4_mapped().is_some_and(|v4| {
                                v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
                            })
                    }
                };
                if is_special {
                    return format!(
                        "Refusing Direct-IP target '{addr_str}': unspecified, multicast, or broadcast address '{target_ip}' is unconditionally blocked."
                    );
                }
                if !allow_non_lan {
                    return format!(
                        "Refusing Direct-IP target '{addr_str}': '{target_ip}' is a non-LAN/public address. Pass --allow-non-lan only if you explicitly intend to reach a routable non-LAN target."
                    );
                }
            }
            _ => {}
        }
    }

    let lower = msg.to_ascii_lowercase();
    if lower.contains("cloud metadata") {
        return format!(
            "Refusing Direct-IP target '{addr_str}': {msg} (unconditionally blocked; cannot be overridden with --allow-non-lan)."
        );
    }
    if lower.contains("allow_non_lan") {
        return format!(
            "Refusing Direct-IP target '{addr_str}': {msg}. Pass --allow-non-lan only if you explicitly intend to reach a routable non-LAN target."
        );
    }
    if lower.contains("unspecified, multicast, or broadcast") {
        return format!("Refusing Direct-IP target '{addr_str}': {msg}.");
    }

    format!("{err}")
}

fn validate_cli_direct_ip_literal(addr_str: &str, allow_non_lan: bool) -> Result<(), String> {
    if let Some(ip) = parse_direct_ip_literal(addr_str) {
        validate_direct_ip_target(ip, allow_non_lan)
            .map(|_| ())
            .map_err(|e| format_direct_ip_policy_error(addr_str, Some(ip), allow_non_lan, &e))?;
    }
    Ok(())
}

async fn probe_cli_direct_ip_async(
    addr_str: &str,
    timeout: Duration,
    allow_non_lan: bool,
) -> Result<DiscoveredDevice, String> {
    validate_cli_direct_ip_literal(addr_str, allow_non_lan)?;
    let parsed_ip = parse_direct_ip_literal(addr_str);
    probe_direct_ip_async_with_policy(addr_str, timeout, allow_non_lan)
        .await
        .map_err(|e| format_direct_ip_policy_error(addr_str, parsed_ip, allow_non_lan, &e))
}

async fn run_discover_async(
    timeout: Duration,
    direct_ip: Option<&str>,
    allow_non_lan: bool,
) -> Result<Vec<DiscoveredDevice>, String> {
    if let Some(addr) = direct_ip {
        let dev = probe_cli_direct_ip_async(addr, timeout, allow_non_lan).await?;
        return Ok(filter_cli_discovered_devices(vec![dev], Some(addr)));
    }
    let devices = discover_receivers_combined_async(timeout).await?;
    Ok(filter_cli_discovered_devices(devices, None))
}

fn resolve_cli_vault_path(cred_file: Option<&str>) -> Result<PathBuf, String> {
    if let Some(path) = cred_file {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err("--cred-file path cannot be empty".to_string());
        }
        return Ok(PathBuf::from(trimmed));
    }
    CredentialVault::default_path_checked().map_err(|e| {
        format!(
            "Cannot determine credential vault location: {e}. Set an absolute XDG_CONFIG_HOME or HOME, or pass --cred-file <PATH>."
        )
    })
}

fn normalize_mac_like(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 12 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(normalize_device_id(trimmed));
    }
    if trimmed.len() == 17 {
        let sep = trimmed.as_bytes()[2];
        if sep == b':' || sep == b'-' {
            let mut count = 0usize;
            let ok = trimmed.split(sep as char).all(|part| {
                count += 1;
                part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit())
            });
            if ok && count == 6 {
                let compact: String = trimmed.chars().filter(|c| *c != ':' && *c != '-').collect();
                return Some(normalize_device_id(&compact));
            }
        }
    }
    None
}

fn extract_host_part_for_match(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || normalize_mac_like(trimmed).is_some() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(sock.ip().to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Some(inner) = trimmed.strip_prefix('[') {
        if let Some((host, _rest)) = inner.split_once(']') {
            let h = host.trim();
            if !h.is_empty() {
                return Some(h.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    // Handle unbracketed IPv6:port aliases like "fe80::1:7000" or hostname:port like "tv.local:7000"
    if let Some((left, right)) = trimmed.rsplit_once(':') {
        if !left.is_empty() && right.parse::<u16>().is_ok() {
            if let Ok(ip) = left.parse::<IpAddr>() {
                return Some(ip.to_string());
            }
            if !left.contains(':') {
                return Some(left.trim_end_matches('.').to_ascii_lowercase());
            }
        }
    }
    Some(trimmed.trim_end_matches('.').to_ascii_lowercase())
}

fn vault_entry_matches_target(key: &str, cred: &DeviceCredential, query: &str) -> bool {
    let needle = query.trim();
    if needle.is_empty() {
        return false;
    }
    if key.eq_ignore_ascii_case(needle) || cred.device_id.eq_ignore_ascii_case(needle) {
        return true;
    }
    if let Some(norm_query_mac) = normalize_mac_like(needle) {
        if normalize_mac_like(key).as_deref() == Some(norm_query_mac.as_str())
            || normalize_mac_like(&cred.device_id).as_deref() == Some(norm_query_mac.as_str())
        {
            return true;
        }
    }
    if let Some(query_host) = extract_host_part_for_match(needle) {
        if let Some(key_host) = extract_host_part_for_match(key) {
            if key_host.eq_ignore_ascii_case(&query_host) {
                return true;
            }
        }
    }
    !cred.device_name.trim().is_empty() && cred.device_name.trim().eq_ignore_ascii_case(needle)
}

/// Removes all matching receiver entries (canonical ID + endpoint aliases) from `vault` via
/// [`CredentialVault::remove_device`], returning `(device_id, device_name)` pairs for removed devices.
fn unpair_from_vault(vault: &mut CredentialVault, target: &str) -> Vec<(String, String)> {
    let mut keys_to_remove: Vec<String> = Vec::new();
    let mut removed_summary: Vec<(String, String)> = Vec::new();

    for (key, cred) in &vault.devices {
        if vault_entry_matches_target(key, cred, target) {
            let remove_key = if !cred.device_id.trim().is_empty() {
                cred.device_id.clone()
            } else {
                key.clone()
            };
            if !keys_to_remove
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&remove_key))
            {
                keys_to_remove.push(remove_key.clone());
                removed_summary.push((remove_key, cred.device_name.clone()));
            }
        }
    }

    let mut actually_removed = Vec::new();
    for (idx, remove_key) in keys_to_remove.iter().enumerate() {
        if vault.remove_device(remove_key) {
            if let Some(summary) = removed_summary.get(idx) {
                actually_removed.push(summary.clone());
            }
        }
    }
    actually_removed
}

fn run_unpair_at_path(
    target: &str,
    vault_path: &std::path::Path,
) -> Result<Vec<(String, String)>, String> {
    let mut vault = CredentialVault::load(vault_path).map_err(|e| {
        format!(
            "Failed to load credential vault '{}': {e}",
            vault_path.display()
        )
    })?;
    let removed = unpair_from_vault(&mut vault, target);
    if removed.is_empty() {
        return Ok(Vec::new());
    }
    vault.save(vault_path).map_err(|e| {
        format!(
            "Failed to save updated credential vault '{}': {e}",
            vault_path.display()
        )
    })?;
    Ok(removed)
}

fn run_unpair(target: &str, cred_file: Option<&str>) -> ExitCode {
    let vault_path = match resolve_cli_vault_path(cred_file) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(1);
        }
    };
    match run_unpair_at_path(target, &vault_path) {
        Ok(removed) if removed.is_empty() => {
            eprintln!(
                "Error: no paired receiver matching '{}' found in {}",
                target.trim(),
                vault_path.display()
            );
            ExitCode::from(1)
        }
        Ok(removed) => {
            for (device_id, device_name) in &removed {
                if device_name.trim().is_empty() {
                    println!(
                        "[ThrowBeam] Unpaired receiver (id={device_id}) from {}",
                        vault_path.display()
                    );
                } else {
                    println!(
                        "[ThrowBeam] Unpaired '{device_name}' (id={device_id}) from {}",
                        vault_path.display()
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(1)
        }
    }
}

fn select_cli_auth_strategy(
    device: &DiscoveredDevice,
    stored_cred: Option<DeviceCredential>,
    explicit_pin: Option<String>,
    transient: bool,
    require_paired: bool,
) -> Result<AirPlay2Auth, String> {
    if require_paired && transient {
        return Err("--require-paired cannot be combined with --transient".to_string());
    }
    if transient {
        return Ok(AirPlay2Auth::TransientPin3939);
    }
    if let Some(cred) = stored_cred {
        return Ok(recommended_auth_strategy_with_policy(
            device,
            Some(cred),
            require_paired,
        ));
    }
    if let Some(pin) = explicit_pin {
        return Ok(AirPlay2Auth::ExplicitPin(pin));
    }
    Ok(recommended_auth_strategy_with_policy(
        device,
        None,
        require_paired,
    ))
}

fn format_cli_identity_mismatch_warning(device: &DiscoveredDevice, err: &CoreError) -> String {
    format!(
        "SECURITY WARNING: Stored Ed25519 identity for '{}' ({}:{}, id={}) could NOT be verified ({err}). \
         Possible active LAN MitM attack or receiver factory reset. \
         Refusing automatic fallback to unverified transient PIN 3939. \
         Re-pair ONLY if you intentionally reset this receiver, by running: \
         throwbeam-cli unpair {} && throwbeam-cli pair --target {}:{}",
        device.name, device.ip, device.port, device.id, device.id, device.ip, device.port
    )
}

fn format_doctor_report_output(report: &DoctorReport, json_output: bool) -> anyhow::Result<String> {
    if json_output {
        serde_json::to_string_pretty(report).context("failed to serialize doctor report as JSON")
    } else {
        Ok(report.render_bundle_text())
    }
}

fn filter_cli_discovered_devices(
    mut devices: Vec<DiscoveredDevice>,
    direct_ip: Option<&str>,
) -> Vec<DiscoveredDevice> {
    if direct_ip.is_none() {
        retain_supported_receivers(&mut devices);
        return devices;
    }
    devices
        .into_iter()
        .filter(|d| {
            if d.discovery_source == throwbeam_core::DiscoverySource::MdnsMulticast {
                d.is_supported_receiver()
            } else {
                true
            }
        })
        .collect()
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn prompt_on_screen_pin(device: &DiscoveredDevice) -> Result<String, throwbeam_core::CoreError> {
    print!(
        "[ThrowBeam] Enter the 4-digit PIN displayed on '{}' ({}:{}): ",
        device.name, device.ip, device.port
    );
    let _ = io::stdout().flush();
    let mut input = String::new();
    io::stdin().read_line(&mut input).map_err(|e| {
        throwbeam_core::CoreError::InvalidArgument(format!("failed to read PIN from stdin: {e}"))
    })?;
    Ok(input.trim().to_string())
}

fn run() -> anyhow::Result<ExitCode> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_cli_args(&raw_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            return Ok(ExitCode::from(2));
        }
    };

    match cmd {
        CliCommand::Version => {
            println!("{}", cli_version_line());
            Ok(ExitCode::SUCCESS)
        }
        CliCommand::Help => {
            print_help();
            Ok(ExitCode::SUCCESS)
        }
        CliCommand::Discover {
            timeout_ms,
            direct_ip,
            parse_features,
            json_output,
            allow_non_lan,
        } => {
            if let Some(feat_str) = parse_features {
                match AirPlayFeatures::parse(&feat_str) {
                    Ok(feat) => {
                        if json_output {
                            let info = serde_json::json!({
                                "input": feat_str,
                                "features_u64": feat.bits(),
                                "features_hex": format!("0x{:016X}", feat.bits()),
                                "screen_mirroring_bit7": feat.supports_screen_mirroring(),
                                "audio_bit9": feat.supports_audio(),
                                "redundant_audio_bit11": feat.supports_redundant_audio(),
                                "alac_bit18": feat.supports_alac(),
                                "aac_eld_bit19": feat.supports_aac_eld(),
                                "coreutils_srp6a_bit38": feat.supports_coreutils_pairing(),
                                "ptp_clock_bit41": feat.supports_ptp(),
                                "screen_multi_hevc_bit42": feat.supports_screen_multi_hevc(),
                            });
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&info)
                                    .context("failed to serialize feature JSON")?
                            );
                        } else {
                            println!(
                                "Parsed 64-bit Features: 0x{:016X} ({})",
                                feat.bits(),
                                feat.bits()
                            );
                            println!(
                                "  - Screen Mirroring (Bit 7):      {}",
                                feat.supports_screen_mirroring()
                            );
                            println!(
                                "  - Realtime Audio (Bit 9):        {}",
                                feat.supports_audio()
                            );
                            println!(
                                "  - RFC 2198 RED Audio (Bit 11):   {}",
                                feat.supports_redundant_audio()
                            );
                            println!(
                                "  - ALAC Lossless Audio (Bit 18):  {}",
                                feat.supports_alac()
                            );
                            println!(
                                "  - AAC-ELD Audio (Bit 19):        {}",
                                feat.supports_aac_eld()
                            );
                            println!(
                                "  - CoreUtils HAP SRP-6a (Bit 38): {}",
                                feat.supports_coreutils_pairing()
                            );
                            println!("  - IEEE 1588 PTP Timing (Bit 41): {}", feat.supports_ptp());
                            println!(
                                "  - Multi-Screen / HEVC (Bit 42):  {}",
                                feat.supports_screen_multi_hevc()
                            );
                        }
                        return Ok(ExitCode::SUCCESS);
                    }
                    Err(e) => {
                        eprintln!("Failed to parse features string '{feat_str}': {e}");
                        return Ok(ExitCode::from(1));
                    }
                }
            }

            let timeout = Duration::from_millis(timeout_ms);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .context("failed to build Tokio runtime for discover")?;
            match rt.block_on(run_discover_async(
                timeout,
                direct_ip.as_deref(),
                allow_non_lan,
            )) {
                Ok(devices) => {
                    if json_output {
                        println!(
                            "{}",
                            format_discovered_devices_json(&devices)
                                .context("failed to serialize devices JSON")?
                        );
                    } else {
                        let wifi = WifiLinkMetrics::read_from_proc();
                        let codecs = probe_linux_h264_backends();
                        println!(
                            "[ThrowBeam] Host Link: wifi={} (iface='{}', RSSI={} dBm, quality={}/70 -> recommended={}) | Codecs={:?}",
                            wifi.has_wifi,
                            wifi.interface,
                            wifi.signal_dbm,
                            wifi.link_quality,
                            wifi.recommended_initial_resolution(),
                            codecs
                        );
                        print!("{}", format_discovered_devices_table(&devices));
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("Discovery error: {e}");
                    Ok(ExitCode::from(1))
                }
            }
        }
        CliCommand::Pair {
            target,
            pin,
            transient,
            cred_file,
            allow_non_lan,
        } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .context("failed to build Tokio runtime for pair")?;
            rt.block_on(run_pair_async(
                target,
                pin,
                transient,
                cred_file,
                allow_non_lan,
            ))
        }
        CliCommand::Unpair { target, cred_file } => Ok(run_unpair(&target, cred_file.as_deref())),
        CliCommand::TestPattern {
            target,
            demo_sink,
            duration_secs,
            fps,
            width,
            height,
            pattern,
            audio,
            pin,
            transient,
            require_paired,
            allow_non_lan,
            cred_file,
            tv_boost,
        } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .context("failed to build Tokio runtime for test-pattern")?;
            rt.block_on(run_test_pattern_async(
                target,
                demo_sink,
                duration_secs,
                fps,
                width,
                height,
                pattern,
                audio,
                pin,
                transient,
                require_paired,
                allow_non_lan,
                cred_file,
                tv_boost,
            ))
        }
        CliCommand::AudioTargets => match list_audio_targets() {
            Ok(targets) => {
                if targets.is_empty() {
                    println!("No active PipeWire Stream/Output/Audio playback nodes found.");
                } else {
                    println!(
                        "{:<10} {:<8} {:<10} {:<24} BINARY",
                        "SERIAL", "NODE_ID", "PID", "APP NAME"
                    );
                    println!("{}", "-".repeat(72));
                    for t in targets {
                        println!(
                            "{:<10} {:<8} {:<10} {:<24} {}",
                            t.object_serial,
                            t.node_id,
                            t.pid.map_or_else(|| "-".to_string(), |p| p.to_string()),
                            t.app_name,
                            t.binary.as_deref().unwrap_or("-")
                        );
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(e) => {
                eprintln!("Error listing PipeWire audio targets: {e}");
                Ok(ExitCode::from(1))
            }
        },
        CliCommand::Doctor {
            bundle,
            json_output,
        } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("failed to build Tokio runtime for doctor")?;
            let report = rt.block_on(collect_doctor_report());
            let _ = bundle; // default text view and --bundle both render the redacted bundle
            let rendered = format_doctor_report_output(&report, json_output)?;
            if json_output {
                println!("{rendered}");
            } else {
                print!("{rendered}");
            }
            Ok(ExitCode::SUCCESS)
        }
        CliCommand::Cast {
            target,
            demo_sink,
            capture_mode,
            audio_app,
            fps,
            quality,
            audio_only,
            encoder,
            duration_secs,
            pin,
            transient,
            require_paired,
            allow_non_lan,
            no_metadata,
            allow_cast_while_locked,
            cred_file,
            no_restore_token,
            tv_boost,
        } => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("failed to build Tokio runtime for cast")?;
            rt.block_on(run_cast_async(
                target,
                demo_sink,
                capture_mode,
                audio_app,
                fps,
                quality,
                audio_only,
                encoder,
                duration_secs,
                pin,
                transient,
                require_paired,
                allow_non_lan,
                no_metadata,
                allow_cast_while_locked,
                cred_file,
                no_restore_token,
                tv_boost,
            ))
        }
    }
}

fn parse_virtual_display_spec(spec: &str) -> Result<CaptureTargetMode, String> {
    let (dims_part, hz_part) = match spec.split_once('@') {
        Some((d, h)) => (d, Some(h)),
        None => (spec, None),
    };
    let (w_str, h_str) = dims_part
        .split_once('x')
        .or_else(|| dims_part.split_once('X'))
        .ok_or_else(|| format!("invalid --virtual '{spec}': expected WxH or WxH@Hz"))?;
    let width = w_str
        .parse::<u32>()
        .map_err(|e| format!("invalid virtual width '{w_str}': {e}"))?
        .clamp(320, 3840);
    let height = h_str
        .parse::<u32>()
        .map_err(|e| format!("invalid virtual height '{h_str}': {e}"))?
        .clamp(240, 2160);
    let refresh_hz = match hz_part {
        Some(h) => h
            .parse::<u32>()
            .map_err(|e| format!("invalid virtual refresh rate '{h}': {e}"))?
            .clamp(24, 60),
        None => 60,
    };
    Ok(CaptureTargetMode::VirtualExtendedDisplay {
        name: "ThrowBeam-Virtual-1".to_string(),
        width,
        height,
        refresh_hz,
    })
}

fn parse_audio_app_selector(audio_app: Option<&str>) -> Option<AudioIsolationTarget> {
    match audio_app {
        None => Some(AudioIsolationTarget::SystemMix {
            mute_local_speakers: false,
        }),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Some(AudioIsolationTarget::SystemMix {
                    mute_local_speakers: false,
                });
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower == "none" || lower == "muted" || lower == "off" {
                return None;
            }
            if let Ok(pid) = trimmed.parse::<u32>() {
                return Some(AudioIsolationTarget::ApplicationProcess {
                    pid,
                    binary_name: None,
                });
            }
            Some(AudioIsolationTarget::ApplicationProcess {
                pid: 0,
                binary_name: Some(trimmed.to_string()),
            })
        }
    }
}

async fn resolve_target_device_async(
    target: Option<&str>,
    allow_non_lan: bool,
) -> Result<DiscoveredDevice, String> {
    resolve_target_device_for_mode_async(target, false, allow_non_lan).await
}

async fn resolve_target_device_for_mode_async(
    target: Option<&str>,
    audio_only: bool,
    allow_non_lan: bool,
) -> Result<DiscoveredDevice, String> {
    if let Some(addr) = target {
        let dev = probe_cli_direct_ip_async(addr, Duration::from_secs(3), allow_non_lan)
            .await
            .map_err(|e| {
                if e.starts_with("Refusing Direct-IP target") {
                    e
                } else {
                    format!("failed to probe target '{addr}': {e}")
                }
            })?;
        return validate_cli_target_device(dev);
    }

    let devices = discover_receivers_combined_async(Duration::from_millis(2500))
        .await
        .map_err(|e| format!("discovery failed: {e}"))?;
    let mut dev = if audio_only {
        select_auto_discovered_target_for_mode(devices, true)?
    } else {
        select_auto_discovered_target(devices)?
    };
    let addr_str = format!("{}:{}", dev.ip, dev.port);
    validate_direct_ip_target(dev.ip, allow_non_lan)
        .map_err(|e| format_direct_ip_policy_error(&addr_str, Some(dev.ip), allow_non_lan, &e))?;
    if dev.realtime_audio_formats == 0 {
        if let Ok(probed) =
            probe_direct_ip_async_with_policy(&addr_str, Duration::from_millis(600), allow_non_lan)
                .await
        {
            dev.merge_from(&probed);
        }
    }
    Ok(dev)
}

fn format_cli_timing_status(session: &AirPlay2Session) -> String {
    let proto = session
        .active_timing_protocol()
        .map_or("Syncing", TimingProtocol::label);
    let mode_detail = match session.timing_mode() {
        Some(TimingMode::PtpConfirmed) => "PTP (confirmed)",
        Some(TimingMode::Ptp) => "PTP",
        Some(TimingMode::NtpFallback) => "NTP fallback",
        Some(TimingMode::Ntp) => "NTP",
        None => proto,
    };
    match session.timing_fallback_reason() {
        Some(reason) if !matches!(reason, TimingFallbackReason::PrimaryConfigured) => {
            format!("{mode_detail} [{}]", reason.description())
        }
        _ => mode_detail.to_string(),
    }
}

struct CliConnectedHandshake {
    client: TokioAirPlay2Client<AirPlay2Session, OsRng>,
    auth_mode: Option<SessionAuthMode>,
    video_cipher: MirrorCipherMode,
    event_port: u16,
    audio_data_port: u16,
    audio_control_port: u16,
    video_data_port: u16,
    #[allow(dead_code)]
    fell_back_to_ptp: bool,
    #[allow(dead_code)]
    fell_back_to_ntp: bool,
}

const CLI_NTP_STALL_FIREWALL_HINT: &str = " (NTP timing received 0 responses and PTP fallback also failed — check whether your local firewall, e.g. UFW, is blocking inbound LAN UDP from the receiver)";

#[inline]
fn format_cli_handshake_error(base: String, fell_back_to_ptp: bool) -> String {
    if fell_back_to_ptp {
        format!("{base}{CLI_NTP_STALL_FIREWALL_HINT}")
    } else {
        base
    }
}

/// Builds the standalone PipeWire audio capture configuration for `throwbeam-cli cast --audio-only`.
///
/// Defaults to ThrowBeam's virtual output sink (`throwbeam_virtual_sink`, `manage_default_sink = true`,
/// muting local speakers and matching Mirror Display / GUI Audio-Only) unless `--audio-app` targets
/// a specific application stream.
fn build_cli_audio_only_capture_config(
    audio_app: Option<&str>,
    audio_target: Option<AudioIsolationTarget>,
    virtual_sink_description: Option<String>,
    sample_rate: u32,
) -> StandaloneAudioCaptureConfig {
    match (audio_app, audio_target) {
        (Some(_), Some(target)) => {
            StandaloneAudioCaptureConfig::for_target(target, virtual_sink_description)
                .with_sample_rate(sample_rate)
        }
        _ => {
            let desc = virtual_sink_description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .or_else(|| Some("ThrowBeam".to_string()));
            StandaloneAudioCaptureConfig::virtual_sink(desc)
                .with_sample_rate(sample_rate)
                .with_manage_default_sink(true)
                .without_silence_pacing()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_drive_cli_handshake<FPin, PinFut>(
    device: &DiscoveredDevice,
    initial_auth: AirPlay2Auth,
    require_paired: bool,
    stream_mode: SessionStreamMode,
    initial_timing_pref: TimingProtocolPreference,
    source_width: u32,
    source_height: u32,
    apply_tv_loudness_gain: bool,
    client_epoch: tokio::time::Instant,
    timeouts: HandshakeTimeouts,
    mut prompt_pin: FPin,
    mut on_paired: impl FnMut(DeviceCredential),
) -> Result<CliConnectedHandshake, String>
where
    FPin: FnMut() -> PinFut,
    PinFut: Future<Output = Result<String, String>>,
{
    let mut budget = HandshakeBudget::new(timeouts.outer_connecting, timeouts.ntp_stall_fallback);
    let mut current_auth = initial_auth;
    let mut attempt_timing = initial_timing_pref;
    let mut fell_back_to_ptp = false;
    let mut fell_back_to_ntp = false;
    let idle_notify = tokio::sync::Notify::new();

    'attempt: loop {
        let now = tokio::time::Instant::now();
        budget.resume_network(now);
        if budget.remaining_outer(now).is_zero() {
            return Err(format_cli_handshake_error(
                "Connection timed out waiting for receiver handshake".to_string(),
                fell_back_to_ptp,
            ));
        }

        let mut session_cfg = AirPlay2SessionConfig::new(device.clone(), current_auth.clone())
            .with_stream_mode(stream_mode)
            .with_timing_protocol(attempt_timing)
            .with_require_paired(require_paired);
        session_cfg.source_width = source_width;
        session_cfg.source_height = source_height;
        session_cfg.paired_at_unix = current_unix_secs();
        session_cfg.apply_tv_loudness_gain = apply_tv_loudness_gain;

        let session = AirPlay2Session::new(session_cfg);
        let mut client =
            TokioAirPlay2Client::with_rng_and_epoch(device.ip, session, OsRng, client_epoch);
        let mut pin_submitted_awaiting_pair = false;
        let mut established_auth_mode: Option<SessionAuthMode> = None;

        let watch_fallback_connect = can_fallback_to_ptp(
            attempt_timing,
            device.features.supports_ptp(),
            fell_back_to_ptp,
            client.protocol().ntp_timing_responses_sent(),
            pin_submitted_awaiting_pair,
        );
        let (connect_deadline, _) =
            budget.next_deadline(tokio::time::Instant::now(), watch_fallback_connect);

        let mut pending_batch: Vec<SessionEvent> = match tokio::time::timeout_at(
            connect_deadline,
            client.connect_control(device.port),
        )
        .await
        {
            Ok(Ok(events)) => events,
            Ok(Err(e)) => {
                if is_identity_verification_mismatch_error(&e) {
                    return Err(format_cli_identity_mismatch_warning(device, &e));
                }
                let now = tokio::time::Instant::now();
                if is_handshake_timeout_error(&e)
                    && can_fallback_to_ptp(
                        attempt_timing,
                        device.features.supports_ptp(),
                        fell_back_to_ptp,
                        client.protocol().ntp_timing_responses_sent(),
                        pin_submitted_awaiting_pair,
                    )
                    && !budget.remaining_outer(now).is_zero()
                {
                    println!(
                        "[ThrowBeam] NTP handshake connect timed out ({e}); retrying once with PTP timing..."
                    );
                    fell_back_to_ptp = true;
                    attempt_timing = TimingProtocolPreference::PtpOnly;
                    budget.reset_attempt(tokio::time::Instant::now());
                    continue 'attempt;
                }
                if is_handshake_timeout_error(&e)
                    && attempt_timing == TimingProtocolPreference::PtpWithNtpFallback
                    && can_fallback_to_ntp(attempt_timing, fell_back_to_ntp)
                    && !budget.remaining_outer(now).is_zero()
                {
                    println!(
                        "[ThrowBeam] PTP handshake connect timed out ({e}); retrying once with NTP timing fallback..."
                    );
                    fell_back_to_ntp = true;
                    attempt_timing = TimingProtocolPreference::NtpOnly;
                    budget.reset_attempt(tokio::time::Instant::now());
                    continue 'attempt;
                }
                return Err(format_cli_handshake_error(
                    format!("Failed to connect control channel: {e}"),
                    fell_back_to_ptp,
                ));
            }
            Err(_elapsed) => {
                let now = tokio::time::Instant::now();
                if can_fallback_to_ptp(
                    attempt_timing,
                    device.features.supports_ptp(),
                    fell_back_to_ptp,
                    client.protocol().ntp_timing_responses_sent(),
                    pin_submitted_awaiting_pair,
                ) && !budget.remaining_outer(now).is_zero()
                {
                    println!(
                        "[ThrowBeam] NTP handshake connect stalled after {:.1}s (0 NTP responses); retrying once with PTP timing...",
                        timeouts.ntp_stall_fallback.as_secs_f32()
                    );
                    fell_back_to_ptp = true;
                    attempt_timing = TimingProtocolPreference::PtpOnly;
                    budget.reset_attempt(tokio::time::Instant::now());
                    continue 'attempt;
                }
                if attempt_timing == TimingProtocolPreference::PtpWithNtpFallback
                    && can_fallback_to_ntp(attempt_timing, fell_back_to_ntp)
                    && !budget.remaining_outer(now).is_zero()
                {
                    println!(
                        "[ThrowBeam] PTP handshake connect stalled; retrying once with NTP timing fallback..."
                    );
                    fell_back_to_ntp = true;
                    attempt_timing = TimingProtocolPreference::NtpOnly;
                    budget.reset_attempt(tokio::time::Instant::now());
                    continue 'attempt;
                }
                return Err(format_cli_handshake_error(
                    "Connection timed out waiting for receiver control channel".to_string(),
                    fell_back_to_ptp,
                ));
            }
        };

        loop {
            let mut pin_requested = false;
            let mut ready_info: Option<(MirrorCipherMode, u16, u16, u16, u16)> = None;
            while let Some(ev) = client.pop_event() {
                pending_batch.push(ev);
            }
            for ev in pending_batch.drain(..) {
                match ev {
                    SessionEvent::Paired(cred) => {
                        on_paired(cred.clone());
                        current_auth = AirPlay2Auth::PairedCredential(cred);
                        pin_submitted_awaiting_pair = false;
                        budget.reset_attempt(tokio::time::Instant::now());
                    }
                    SessionEvent::AuthModeEstablished(mode) => {
                        established_auth_mode = Some(mode);
                        if mode.is_verified() {
                            println!(
                                "[ThrowBeam] Auth established: {} (receiver identity verified)",
                                mode.label()
                            );
                        } else {
                            println!(
                                "[ThrowBeam] Auth established: {} (WARNING: receiver identity is not cryptographically verified; use --require-paired for Ed25519 verification)",
                                mode.label()
                            );
                        }
                    }
                    SessionEvent::PinRequired => {
                        pin_requested = true;
                    }
                    SessionEvent::StreamingReady {
                        video_cipher,
                        event_port,
                        audio_data_port,
                        audio_control_port,
                        video_data_port,
                    } => {
                        ready_info = Some((
                            video_cipher,
                            event_port,
                            audio_data_port,
                            audio_control_port,
                            video_data_port,
                        ));
                    }
                    _ => {}
                }
            }

            if let Some((
                video_cipher,
                event_port,
                audio_data_port,
                audio_control_port,
                video_data_port,
            )) = ready_info
            {
                let protocol_fell_back_to_ntp = fell_back_to_ntp
                    || client.protocol().timing_mode() == Some(TimingMode::NtpFallback)
                    || client
                        .protocol()
                        .timing_fallback_reason()
                        .is_some_and(|r| !matches!(r, TimingFallbackReason::PrimaryConfigured));
                let auth_mode = established_auth_mode.or_else(|| client.protocol().auth_mode());
                return Ok(CliConnectedHandshake {
                    client,
                    auth_mode,
                    video_cipher,
                    event_port,
                    audio_data_port,
                    audio_control_port,
                    video_data_port,
                    fell_back_to_ptp,
                    fell_back_to_ntp: protocol_fell_back_to_ntp,
                });
            }

            if pin_requested {
                // Pause network handshake budget while waiting for interactive CLI PIN input!
                budget.pause_for_pin(tokio::time::Instant::now());
                let entered_pin = match prompt_pin().await {
                    Ok(p) => p,
                    Err(e) => {
                        best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                        return Err(e);
                    }
                };

                let resume_now = tokio::time::Instant::now();
                budget.resume_network(resume_now);
                if budget.remaining_outer(resume_now).is_zero() {
                    best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                    return Err(format_cli_handshake_error(
                        "Connection timed out waiting for receiver handshake".to_string(),
                        fell_back_to_ptp,
                    ));
                }

                if matches!(current_auth, AirPlay2Auth::InteractiveOnScreenPin) {
                    pin_submitted_awaiting_pair = true;
                }
                let supply_deadline = budget.outer_deadline(resume_now);
                match tokio::time::timeout_at(supply_deadline, client.supply_pin(entered_pin)).await
                {
                    Ok(Ok(evs)) => {
                        pending_batch.extend(evs);
                        continue;
                    }
                    Ok(Err(e)) => {
                        while let Some(ev) = client.pop_event() {
                            if let SessionEvent::Paired(cred) = ev {
                                on_paired(cred);
                            }
                        }
                        if is_identity_verification_mismatch_error(&e) {
                            return Err(format_cli_identity_mismatch_warning(device, &e));
                        }
                        return Err(format!("PIN submission failed: {e}"));
                    }
                    Err(_elapsed) => {
                        return Err(
                            "Connection timed out while verifying PIN with receiver".to_string()
                        );
                    }
                }
            }

            let step_now = tokio::time::Instant::now();
            if budget.remaining_outer(step_now).is_zero() {
                best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                return Err("Connection timed out waiting for receiver handshake".to_string());
            }

            let watch_ntp_fallback = can_fallback_to_ptp(
                attempt_timing,
                device.features.supports_ptp(),
                fell_back_to_ptp,
                client.protocol().ntp_timing_responses_sent(),
                pin_submitted_awaiting_pair,
            );
            let outer_deadline = budget.outer_deadline(step_now);
            let (step_deadline, is_ntp_fallback_deadline) =
                budget.next_deadline(step_now, watch_ntp_fallback);
            let hard_deadline = if is_ntp_fallback_deadline {
                (step_deadline + Duration::from_millis(50)).min(outer_deadline)
            } else {
                outer_deadline
            };

            let step_res = tokio::time::timeout_at(
                hard_deadline,
                client.step_with_notifiers(&idle_notify, &idle_notify, Some(step_deadline)),
            )
            .await;

            match step_res {
                Ok(Ok(ClientStepWake::Events(evs))) => {
                    pending_batch.extend(evs);
                }
                Ok(Ok(ClientStepWake::AudioNotified | ClientStepWake::VideoNotified)) => {}
                Ok(Ok(ClientStepWake::ExternalDeadline)) => {
                    while let Some(ev) = client.pop_event() {
                        if let SessionEvent::Paired(cred) = ev {
                            on_paired(cred.clone());
                            current_auth = AirPlay2Auth::PairedCredential(cred);
                            pin_submitted_awaiting_pair = false;
                        }
                    }

                    let now = tokio::time::Instant::now();
                    if is_ntp_fallback_deadline
                        && can_fallback_to_ptp(
                            attempt_timing,
                            device.features.supports_ptp(),
                            fell_back_to_ptp,
                            client.protocol().ntp_timing_responses_sent(),
                            pin_submitted_awaiting_pair,
                        )
                        && !budget.remaining_outer(now).is_zero()
                    {
                        println!(
                            "[ThrowBeam] NTP timing handshake stalled after {:.1}s (0 NTP responses); retrying once with PTP timing...",
                            budget.attempt_elapsed(now).as_secs_f32()
                        );
                        best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                        fell_back_to_ptp = true;
                        attempt_timing = TimingProtocolPreference::PtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }

                    if budget.remaining_outer(now).is_zero() {
                        best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                        return Err(format_cli_handshake_error(
                            "Connection timed out waiting for receiver handshake".to_string(),
                            fell_back_to_ptp,
                        ));
                    }
                }
                Ok(Err(e)) => {
                    while let Some(ev) = client.pop_event() {
                        if let SessionEvent::Paired(cred) = ev {
                            on_paired(cred.clone());
                            current_auth = AirPlay2Auth::PairedCredential(cred);
                            pin_submitted_awaiting_pair = false;
                        }
                    }
                    if is_identity_verification_mismatch_error(&e) {
                        return Err(format_cli_identity_mismatch_warning(device, &e));
                    }
                    let now = tokio::time::Instant::now();
                    if is_handshake_timeout_error(&e)
                        && can_fallback_to_ptp(
                            attempt_timing,
                            device.features.supports_ptp(),
                            fell_back_to_ptp,
                            client.protocol().ntp_timing_responses_sent(),
                            pin_submitted_awaiting_pair,
                        )
                        && !budget.remaining_outer(now).is_zero()
                    {
                        println!(
                            "[ThrowBeam] NTP timing handshake timed out ({e}; 0 NTP responses); retrying once with PTP timing..."
                        );
                        best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                        fell_back_to_ptp = true;
                        attempt_timing = TimingProtocolPreference::PtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }
                    if is_handshake_timeout_error(&e)
                        && attempt_timing == TimingProtocolPreference::PtpWithNtpFallback
                        && can_fallback_to_ntp(attempt_timing, fell_back_to_ntp)
                        && !budget.remaining_outer(now).is_zero()
                    {
                        println!(
                            "[ThrowBeam] PTP timing handshake timed out ({e}); retrying once with NTP timing fallback..."
                        );
                        best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                        fell_back_to_ntp = true;
                        attempt_timing = TimingProtocolPreference::NtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }
                    return Err(format_cli_handshake_error(
                        format!("Session handshake failed: {e}"),
                        fell_back_to_ptp,
                    ));
                }
                Err(_elapsed) => {
                    while let Some(ev) = client.pop_event() {
                        if let SessionEvent::Paired(cred) = ev {
                            on_paired(cred.clone());
                            current_auth = AirPlay2Auth::PairedCredential(cred);
                            pin_submitted_awaiting_pair = false;
                        }
                    }
                    let now = tokio::time::Instant::now();
                    if is_ntp_fallback_deadline
                        && can_fallback_to_ptp(
                            attempt_timing,
                            device.features.supports_ptp(),
                            fell_back_to_ptp,
                            client.protocol().ntp_timing_responses_sent(),
                            pin_submitted_awaiting_pair,
                        )
                        && !budget.remaining_outer(now).is_zero()
                    {
                        println!(
                            "[ThrowBeam] NTP timing handshake stalled after {:.1}s (0 NTP responses); retrying once with PTP timing...",
                            budget.attempt_elapsed(now).as_secs_f32()
                        );
                        fell_back_to_ptp = true;
                        attempt_timing = TimingProtocolPreference::PtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }
                    if attempt_timing == TimingProtocolPreference::PtpWithNtpFallback
                        && can_fallback_to_ntp(attempt_timing, fell_back_to_ntp)
                        && !budget.remaining_outer(now).is_zero()
                    {
                        println!(
                            "[ThrowBeam] PTP timing handshake stalled; retrying once with NTP timing fallback..."
                        );
                        best_effort_teardown(&mut client, timeouts.fallback_teardown).await;
                        fell_back_to_ntp = true;
                        attempt_timing = TimingProtocolPreference::NtpOnly;
                        budget.reset_attempt(tokio::time::Instant::now());
                        continue 'attempt;
                    }
                    return Err(format_cli_handshake_error(
                        "Connection timed out waiting for receiver handshake".to_string(),
                        fell_back_to_ptp,
                    ));
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliPairOutcome {
    TransientVerified,
    Paired(DeviceCredential),
}

async fn drive_cli_pair_only<FPin, PinFut>(
    device: &DiscoveredDevice,
    auth: AirPlay2Auth,
    outer_timeout: Duration,
    mut prompt_pin: FPin,
) -> Result<CliPairOutcome, String>
where
    FPin: FnMut() -> PinFut,
    PinFut: Future<Output = Result<String, String>>,
{
    let is_transient = matches!(auth, AirPlay2Auth::TransientPin3939);
    let mut budget = HandshakeBudget::new(outer_timeout, outer_timeout);
    let now = tokio::time::Instant::now();
    budget.resume_network(now);
    if budget.remaining_outer(now).is_zero() {
        return Err("Pairing timed out waiting for receiver handshake".to_string());
    }

    let mut session_cfg = AirPlay2SessionConfig::new(device.clone(), auth);
    session_cfg.pair_only = true;
    session_cfg.paired_at_unix = current_unix_secs();

    let session = AirPlay2Session::new(session_cfg);
    let mut client = TokioAirPlay2Client::with_rng_and_epoch(device.ip, session, OsRng, now);

    let connect_deadline = budget.outer_deadline(tokio::time::Instant::now());
    let mut pending_batch: Vec<SessionEvent> = match tokio::time::timeout_at(
        connect_deadline,
        client.connect_control(device.port),
    )
    .await
    {
        Ok(Ok(events)) => events,
        Ok(Err(e)) => {
            if is_identity_verification_mismatch_error(&e) {
                return Err(format_cli_identity_mismatch_warning(device, &e));
            }
            return Err(format!("{e}"));
        }
        Err(_elapsed) => {
            return Err("Pairing timed out waiting for receiver control channel".to_string());
        }
    };

    let mut paired_cred: Option<DeviceCredential> = None;
    let mut torndown = false;

    loop {
        let mut pin_requested = false;
        while let Some(ev) = client.pop_event() {
            pending_batch.push(ev);
        }
        for ev in pending_batch.drain(..) {
            match ev {
                SessionEvent::Paired(cred) => {
                    paired_cred = Some(cred);
                }
                SessionEvent::PinRequired => {
                    pin_requested = true;
                }
                SessionEvent::Torndown => {
                    torndown = true;
                }
                _ => {}
            }
        }

        if torndown || client.protocol().is_closed() {
            if let Some(cred) = paired_cred {
                return Ok(CliPairOutcome::Paired(cred));
            }
            if is_transient {
                return Ok(CliPairOutcome::TransientVerified);
            }
            return Err("Receiver closed control channel before pairing completed".to_string());
        }

        if pin_requested {
            // Pause network handshake budget while waiting for interactive CLI PIN input.
            budget.pause_for_pin(tokio::time::Instant::now());
            let entered_pin = prompt_pin().await?;

            let resume_now = tokio::time::Instant::now();
            budget.resume_network(resume_now);
            if budget.remaining_outer(resume_now).is_zero() {
                return Err("Pairing timed out waiting for receiver handshake".to_string());
            }

            let supply_deadline = budget.outer_deadline(resume_now);
            match tokio::time::timeout_at(supply_deadline, client.supply_pin(entered_pin)).await {
                Ok(Ok(evs)) => {
                    pending_batch.extend(evs);
                    continue;
                }
                Ok(Err(e)) => return Err(format!("PIN submission failed: {e}")),
                Err(_elapsed) => {
                    return Err("Pairing timed out while verifying PIN with receiver".to_string());
                }
            }
        }

        let step_now = tokio::time::Instant::now();
        if budget.remaining_outer(step_now).is_zero() {
            return Err("Pairing timed out waiting for receiver response".to_string());
        }
        let step_deadline = budget.outer_deadline(step_now);
        match tokio::time::timeout_at(step_deadline, client.step()).await {
            Ok(Ok(evs)) => pending_batch.extend(evs),
            Ok(Err(e)) => {
                if is_identity_verification_mismatch_error(&e) {
                    return Err(format_cli_identity_mismatch_warning(device, &e));
                }
                return Err(format!("{e}"));
            }
            Err(_elapsed) => {
                return Err("Pairing timed out waiting for receiver response".to_string());
            }
        }
    }
}

async fn run_pair_async(
    target: Option<String>,
    pin: Option<String>,
    transient: bool,
    cred_file: Option<String>,
    allow_non_lan: bool,
) -> anyhow::Result<ExitCode> {
    let vault_path = if transient {
        None
    } else {
        let path = match resolve_cli_vault_path(cred_file.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error: {e}");
                return Ok(ExitCode::from(1));
            }
        };
        if let Err(e) = CredentialVault::load(&path) {
            eprintln!(
                "Error: failed to inspect credential vault '{}': {e}",
                path.display()
            );
            return Ok(ExitCode::from(1));
        }
        Some(path)
    };

    let device = match resolve_target_device_async(target.as_deref(), allow_non_lan).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error: {e}");
            return Ok(ExitCode::from(1));
        }
    };
    println!(
        "[ThrowBeam] Target: '{}' ({}) at {}:{} | statusFlags=0x{:X} (requires_pin={})",
        device.name,
        device.model,
        device.ip,
        device.port,
        device.status_flags.bits(),
        device.requires_pairing()
    );

    let auth = if transient {
        AirPlay2Auth::TransientPin3939
    } else if let Some(explicit_pin) = pin {
        AirPlay2Auth::ExplicitPin(explicit_pin)
    } else {
        println!("[ThrowBeam] Requesting 4-digit on-screen PIN via POST /pair-pin-start...");
        AirPlay2Auth::InteractiveOnScreenPin
    };

    let outcome = drive_cli_pair_only(&device, auth, OUTER_CONNECTING_HANDSHAKE_TIMEOUT, || {
        let dev_clone = device.clone();
        async move {
            tokio::task::spawn_blocking(move || prompt_on_screen_pin(&dev_clone))
                .await
                .map_err(|e| format!("PIN prompt task failed: {e}"))?
                .map_err(|e| format!("PIN prompt failed: {e}"))
        }
    })
    .await;

    match outcome {
        Ok(CliPairOutcome::TransientVerified) => {
            println!("[ThrowBeam] Transient PIN 3939 pairing (M1-M4) verified OK!");
            Ok(ExitCode::SUCCESS)
        }
        Ok(CliPairOutcome::Paired(mut cred)) => {
            cred.device_name = device.name.clone();
            let vault_path = match vault_path {
                Some(p) => p,
                None => match resolve_cli_vault_path(cred_file.as_deref()) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Error: {e}");
                        return Ok(ExitCode::from(1));
                    }
                },
            };
            let mut vault = match CredentialVault::load(&vault_path) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!(
                        "Failed to load credential vault '{}': {e}",
                        vault_path.display()
                    );
                    return Ok(ExitCode::from(1));
                }
            };
            let endpoint_alias = format!("{}:{}", device.ip, device.port);
            vault.put(cred.clone(), Some(&endpoint_alias));
            if device.id != cred.device_id {
                vault.put(cred.clone(), Some(&device.id));
            }
            if let Err(e) = vault.save(&vault_path) {
                eprintln!(
                    "Failed to save credentials to '{}': {e}",
                    vault_path.display()
                );
                return Ok(ExitCode::from(1));
            }
            println!(
                "[ThrowBeam] Paired successfully with '{}' (accessory_id={}, client_uuid={})",
                device.name, cred.device_id, cred.client_uuid
            );
            println!(
                "[ThrowBeam] Saved Ed25519 credentials to {}",
                vault_path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            if e.starts_with("SECURITY WARNING:") {
                eprintln!("[ThrowBeam] {e}");
            } else if transient {
                eprintln!("Transient pairing failed: {e}");
            } else {
                eprintln!("Pairing failed: {e}");
            }
            Ok(ExitCode::from(1))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_test_pattern_async(
    target: Option<String>,
    demo_sink: bool,
    duration_secs: u64,
    fps: u32,
    width: u32,
    height: u32,
    pattern: String,
    audio: String,
    pin: Option<String>,
    transient: bool,
    require_paired: bool,
    allow_non_lan: bool,
    cred_file: Option<String>,
    tv_boost: bool,
) -> anyhow::Result<ExitCode> {
    let demo_receiver = if demo_sink {
        match DemoLoopbackReceiver::start().await {
            Ok(rx) => {
                println!(
                    "[ThrowBeam] Started in-process Loopback Demo Sink on {}",
                    rx.control_addr()
                );
                Some(rx)
            }
            Err(e) => {
                eprintln!("Error: failed to start Loopback Demo Sink: {e}");
                return Ok(ExitCode::from(1));
            }
        }
    } else {
        None
    };

    let device = if let Some(ref demo) = demo_receiver {
        demo.discovered_device()
    } else {
        match resolve_target_device_async(target.as_deref(), allow_non_lan).await {
            Ok(d) => d,
            Err(e) => {
                eprintln!("Error: {e}");
                return Ok(ExitCode::from(1));
            }
        }
    };

    let style = match pattern.to_ascii_lowercase().as_str() {
        "gray" | "i16x16" | "compact" => SyntheticPatternStyle::CompactGrayI16x16,
        _ => SyntheticPatternStyle::AnimatedColorBarsIPcm,
    };
    let audio_enabled = audio != "none";

    println!(
        "[ThrowBeam] Target: '{}' ({}) at {}:{} | id={} | statusFlags=0x{:X}",
        device.name,
        device.model,
        device.ip,
        device.port,
        device.id,
        device.status_flags.bits()
    );

    let endpoint_alias = format!("{}:{}", device.ip, device.port);
    let mut vault_state: Option<(PathBuf, CredentialVault)> = None;
    let auth = if let Some(ref demo) = demo_receiver {
        println!("[ThrowBeam] Auth mode: Loopback Pair-Verify (V1-V4) with ephemeral demo keypair");
        AirPlay2Auth::PairedCredential(demo.paired_credential())
    } else if transient && !require_paired {
        println!("[ThrowBeam] Auth mode: Transient HAP SRP-6a (PIN 3939)");
        AirPlay2Auth::TransientPin3939
    } else {
        let vault_path = match resolve_cli_vault_path(cred_file.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error: {e}");
                return Ok(ExitCode::from(1));
            }
        };
        let vault = match CredentialVault::load(&vault_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "Error: failed to load credential vault '{}': {e}",
                    vault_path.display()
                );
                return Ok(ExitCode::from(1));
            }
        };
        let stored = vault
            .get(&device.id)
            .or_else(|| vault.get(&endpoint_alias))
            .cloned();
        let chosen = match select_cli_auth_strategy(&device, stored, pin, transient, require_paired)
        {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Error: {e}");
                return Ok(ExitCode::from(2));
            }
        };
        match &chosen {
            AirPlay2Auth::PairedCredential(_) => println!(
                "[ThrowBeam] Auth mode: Pair-Verify (V1-V4) using cached credentials from {}",
                vault_path.display()
            ),
            AirPlay2Auth::ExplicitPin(_) => println!(
                "[ThrowBeam] Auth mode: Explicit PIN Pair-Setup (M1-M6) -> Pair-Verify"
            ),
            AirPlay2Auth::TransientPin3939 => println!(
                "[ThrowBeam] Receiver does not require PIN; using Transient HAP SRP-6a (PIN 3939)"
            ),
            AirPlay2Auth::InteractiveOnScreenPin if require_paired => println!(
                "[ThrowBeam] Verified pairing required (--require-paired) and no cached credential found; triggering POST /pair-pin-start..."
            ),
            AirPlay2Auth::InteractiveOnScreenPin => println!(
                "[ThrowBeam] Receiver requires PIN and no cached credential found; triggering POST /pair-pin-start..."
            ),
        }
        vault_state = Some((vault_path, vault));
        chosen
    };

    // Validate initial synthetic frame dimensions before handshake and paired CodecData + IDR loop.
    let first = build_synthetic_h264_test_frame(width, height, 0, style);
    let initial_timing_pref = TimingProtocolPreference::from_env();
    let client_epoch = tokio::time::Instant::now();

    let connected = match connect_and_drive_cli_handshake(
        &device,
        auth,
        require_paired,
        SessionStreamMode::VideoAndAudio,
        initial_timing_pref,
        first.width,
        first.height,
        tv_boost,
        client_epoch,
        HandshakeTimeouts::DEFAULT,
        || {
            let dev_clone = device.clone();
            async move {
                tokio::task::spawn_blocking(move || prompt_on_screen_pin(&dev_clone))
                    .await
                    .map_err(|e| format!("PIN prompt task failed: {e}"))?
                    .map_err(|e| format!("PIN prompt failed: {e}"))
            }
        },
        |mut cred| {
            if let Some((ref vault_path, ref mut vault)) = vault_state {
                cred.device_name = device.name.clone();
                vault.put(cred.clone(), Some(&endpoint_alias));
                if device.id != cred.device_id {
                    vault.put(cred, Some(&device.id));
                }
                if let Err(e) = vault.save(vault_path) {
                    eprintln!(
                        "[ThrowBeam] Warning: failed to persist paired credentials to '{}': {e}",
                        vault_path.display()
                    );
                }
            }
        },
    )
    .await
    {
        Ok(c) => c,
        Err(msg) => {
            if msg.starts_with("SECURITY WARNING:") {
                eprintln!("[ThrowBeam] {msg}");
            } else {
                eprintln!("[ThrowBeam] Connection / RTSP SETUP failed: {msg}");
            }
            if let Some(demo) = demo_receiver {
                demo.shutdown().await;
            }
            return Ok(ExitCode::from(1));
        }
    };

    let mut client = connected.client;
    client
        .protocol_mut()
        .set_source_dimensions(first.width, first.height);
    let negotiated_sr = client.protocol().audio_sample_rate();
    let timing_tag = match client.protocol().timing_mode() {
        Some(throwbeam_core::TimingMode::Ntp | throwbeam_core::TimingMode::NtpFallback) => {
            "NTP 0xD4"
        }
        Some(throwbeam_core::TimingMode::Ptp | throwbeam_core::TimingMode::PtpConfirmed) => {
            "PTP 0xD7"
        }
        None => "Syncing",
    };
    let auth_label = connected
        .auth_mode
        .or_else(|| client.protocol().auth_mode())
        .map_or("Unknown", SessionAuthMode::label);
    println!(
        "[ThrowBeam] Session ACTIVE (sans-I/O Tokio)! auth={} | cipher={} | audio={} | clockID=0x{:016X} | eventPort={} | audioDataPort={} | audioCtrlPort={} ({}) | videoDataPort={}",
        auth_label,
        connected.video_cipher.as_str(),
        client.protocol().negotiated_audio_codec().label(tv_boost),
        client.protocol().clock_id(),
        connected.event_port,
        connected.audio_data_port,
        connected.audio_control_port,
        timing_tag,
        connected.video_data_port
    );

    println!(
        "[ThrowBeam] Streaming synthetic H.264 ({}x{} @ {} fps, style={:?}, audio={}) for {}s...",
        first.width, first.height, fps, style, audio, duration_secs
    );

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_sig = Arc::clone(&shutdown);
    let ctrl_c_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            shutdown_sig.store(true, Ordering::Release);
        }
    });

    let handle_events = |events: Vec<SessionEvent>, shutdown_flag: &AtomicBool| {
        for ev in events {
            match ev {
                SessionEvent::AuthModeEstablished(mode) => {
                    println!("[ThrowBeam] Auth established: {}", mode.label());
                }
                SessionEvent::TimingNegotiated { mode, clock_id } => {
                    println!(
                        "[ThrowBeam] Timing mode updated: {mode:?} (clockID=0x{clock_id:016X})"
                    );
                }
                SessionEvent::Torndown => {
                    println!("[ThrowBeam] Receiver ended session cleanly.");
                    shutdown_flag.store(true, Ordering::Release);
                }
                _ => {}
            }
        }
    };

    let start = tokio::time::Instant::now();
    let total_dur = Duration::from_secs(duration_secs.max(1));
    let end_at = start + total_dur;
    let frame_interval = Duration::from_micros(1_000_000 / (fps.max(1) as u64));
    let mut next_frame_at = start;
    let mut next_audio_at = start;
    let mut next_log_at = start + Duration::from_secs(2);
    let mut frame_idx = 0u32;
    let mut audio_frame_idx = 0u64;
    let mut tone_gen = StereoTestToneGenerator::with_sample_rate(negotiated_sr);
    let mut stream_err: Option<String> = None;

    while !shutdown.load(Ordering::Acquire) && !client.protocol().is_closed() {
        let now = tokio::time::Instant::now();
        if now >= end_at {
            break;
        }

        if now >= next_log_at {
            let v_stats = client.protocol().video_stats();
            let a_stats = client.protocol().audio_stats();
            let fb_count = client.protocol().rtsp().map_or(0, |r| r.feedback_count());
            let sync_pkts = client
                .protocol()
                .clock_sync()
                .map_or(0, |c| c.packets_sent());
            println!(
                "[ThrowBeam] Heartbeat OK | frames={} bytes={} audio_pkts={} nacks={} retransmits={} feedback={} avg_write={}us ptp_pkts={}",
                v_stats.frames_sent,
                v_stats.bytes_sent,
                a_stats.packets_sent,
                a_stats.nacks_received,
                a_stats.retransmits_sent,
                fb_count,
                v_stats.avg_write_latency_us,
                sync_pkts
            );
            next_log_at = now + Duration::from_secs(2);
        }

        if audio_enabled && now >= next_audio_at {
            let generated = tone_gen.next_frame();
            match client
                .send_audio_frame(
                    &generated.payload,
                    generated.format == AudioFormat::PcmS16Le,
                )
                .await
            {
                Ok(events) => {
                    if !events.is_empty() {
                        handle_events(events, &shutdown);
                    }
                }
                Err(e) => {
                    stream_err = Some(format!(
                        "[ThrowBeam] Audio frame write failed at frame {audio_frame_idx}: {e}"
                    ));
                    break;
                }
            }
            audio_frame_idx = audio_frame_idx.wrapping_add(1);
            let next_audio_ns =
                (audio_frame_idx as u128 * ALAC_FRAME_SAMPLES as u128 * 1_000_000_000)
                    / negotiated_sr as u128;
            next_audio_at = start + Duration::from_nanos(next_audio_ns as u64);
        }

        if shutdown.load(Ordering::Acquire) || client.protocol().is_closed() {
            break;
        }

        if now >= next_frame_at {
            let f = build_synthetic_h264_test_frame(width, height, frame_idx, style);
            let now_ns = client.now_ns();
            if let Err(e) =
                client
                    .protocol_mut()
                    .send_codec_data_for_pts(now_ns, now_ns, &f.avcc_record())
            {
                stream_err = Some(format!(
                    "[ThrowBeam] avcC CodecData framing failed at frame {frame_idx}: {e}"
                ));
                break;
            }
            let au = f.avcc_idr_au();
            match client
                .send_video_frame(&au, true, now_ns, f.width, f.height)
                .await
            {
                Ok(events) => {
                    if !events.is_empty() {
                        handle_events(events, &shutdown);
                    }
                }
                Err(e) => {
                    stream_err = Some(format!(
                        "[ThrowBeam] Video frame write failed at frame {frame_idx}: {e}"
                    ));
                    break;
                }
            }
            frame_idx = frame_idx.wrapping_add(1);
            next_frame_at += frame_interval;
        }

        if shutdown.load(Ordering::Acquire) || client.protocol().is_closed() {
            break;
        }

        let step_now = tokio::time::Instant::now();
        let mut wake_at = end_at
            .min(next_log_at)
            .min(next_frame_at)
            .min(step_now + Duration::from_millis(250));
        if audio_enabled {
            wake_at = wake_at.min(next_audio_at);
        }

        match tokio::time::timeout_at(wake_at, client.step()).await {
            Ok(Ok(events)) => {
                if !events.is_empty() {
                    handle_events(events, &shutdown);
                }
            }
            Ok(Err(e)) => {
                stream_err = Some(format!("[ThrowBeam] Transport loop error: {e}"));
                break;
            }
            Err(_elapsed) => {}
        }
    }

    ctrl_c_task.abort();

    if let Some(err_msg) = stream_err {
        eprintln!("{err_msg}");
        best_effort_teardown(&mut client, Duration::from_secs(2)).await;
        if let Some(demo) = demo_receiver {
            demo.shutdown().await;
        }
        return Ok(ExitCode::from(1));
    }

    println!("[ThrowBeam] Sending Dual TEARDOWN...");
    best_effort_teardown(&mut client, Duration::from_secs(2)).await;

    let v_stats = client.protocol().video_stats();
    let a_stats = client.protocol().audio_stats();
    let fb_count = client.protocol().rtsp().map_or(0, |r| r.feedback_count());
    let sync_sent = client
        .protocol()
        .clock_sync()
        .map_or(0, |c| c.packets_sent());

    if let Some(demo) = demo_receiver {
        let demo_snap = demo.stats().snapshot();
        println!(
            "[ThrowBeam] Loopback Demo Sink verified: rx_v_frames={} (kf={}), rx_v_bytes={}, rx_a_pkts={}, rx_feedback={}, rx_teardowns={}",
            demo_snap.video_frames_received,
            demo_snap.video_keyframes_received,
            demo_snap.video_bytes_received,
            demo_snap.audio_packets_received,
            demo_snap.feedback_heartbeats_received,
            demo_snap.teardowns_received
        );
        demo.shutdown().await;
    }

    println!(
        "[ThrowBeam] Clean shutdown complete! Summary: frames_sent={}, keyframes={}, bytes_sent={}, audio_packets_sent={}, nacks={}, retransmits={}, heartbeats={}, ptp_time_announce={}, avg_write_us={}",
        v_stats.frames_sent,
        v_stats.keyframes_sent,
        v_stats.bytes_sent,
        a_stats.packets_sent,
        a_stats.nacks_received,
        a_stats.retransmits_sent,
        fb_count,
        sync_sent,
        v_stats.avg_write_latency_us
    );
    Ok(ExitCode::SUCCESS)
}

#[derive(Debug, Default)]
struct CliNowPlayingState {
    last_meta_key: Option<(String, String, String)>,
    last_artwork: Option<Vec<u8>>,
    last_progress: Option<(u64, u64)>,
}

async fn forward_now_playing_update(
    client: &mut TokioAirPlay2Client<AirPlay2Session, OsRng>,
    state: &mut CliNowPlayingState,
    update: &NowPlayingUpdate,
    shutdown: &AtomicBool,
    handle_events: &impl Fn(Vec<SessionEvent>, &AtomicBool),
) {
    if shutdown.load(Ordering::Acquire) || client.protocol().is_closed() {
        return;
    }

    let meta_key = (
        update.title.clone(),
        update.artist.clone(),
        update.album.clone(),
    );
    let has_text =
        !update.title.is_empty() || !update.artist.is_empty() || !update.album.is_empty();
    let meta_changed = state.last_meta_key.as_ref() != Some(&meta_key);

    if has_text && meta_changed {
        let mut meta = NowPlayingMetadata::new(update.title.clone());
        if !update.artist.is_empty() {
            meta = meta.with_artist(update.artist.clone());
        }
        if !update.album.is_empty() {
            meta = meta.with_album(update.album.clone());
        }
        if let Ok(events) = client.set_now_playing_metadata(&meta).await {
            if !events.is_empty() {
                handle_events(events, shutdown);
            }
        }
        match (update.artist.is_empty(), update.title.is_empty()) {
            (false, false) => {
                println!(
                    "[ThrowBeam] Now Playing: {} — {}",
                    update.artist, update.title
                );
            }
            (true, false) => {
                println!("[ThrowBeam] Now Playing: {}", update.title);
            }
            (false, true) => {
                println!("[ThrowBeam] Now Playing: {}", update.artist);
            }
            (true, true) => {}
        }
        state.last_meta_key = Some(meta_key);
    }

    if shutdown.load(Ordering::Acquire) || client.protocol().is_closed() {
        return;
    }

    if let Some(png_bytes) = update.artwork_png.as_deref() {
        if !png_bytes.is_empty() && state.last_artwork.as_deref() != Some(png_bytes) {
            if let Ok(events) = client.set_artwork(MIME_IMAGE_PNG, png_bytes).await {
                if !events.is_empty() {
                    handle_events(events, shutdown);
                }
            }
            state.last_artwork = Some(png_bytes.to_vec());
        }
    } else if meta_changed {
        state.last_artwork = None;
    }

    if shutdown.load(Ordering::Acquire) || client.protocol().is_closed() {
        return;
    }

    let pos_us = u64::try_from(update.position_us).unwrap_or(0);
    let len_us = u64::try_from(update.length_us).unwrap_or(0);
    let should_send_progress = len_us > 0 || pos_us > 0;
    if should_send_progress && (meta_changed || state.last_progress != Some((pos_us, len_us))) {
        if let Ok(events) = client.set_playback_progress_us(pos_us, len_us).await {
            if !events.is_empty() {
                handle_events(events, shutdown);
            }
        }
        state.last_progress = Some((pos_us, len_us));
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_cast_async(
    target: Option<String>,
    demo_sink: bool,
    capture_mode: CaptureTargetMode,
    audio_app: Option<String>,
    fps: u32,
    quality: StreamQualityPreset,
    audio_only: bool,
    encoder: EncoderPreference,
    duration_secs: Option<u64>,
    pin: Option<String>,
    transient: bool,
    require_paired: bool,
    allow_non_lan: bool,
    no_metadata: bool,
    allow_cast_while_locked: bool,
    cred_file: Option<String>,
    no_restore_token: bool,
    tv_boost: bool,
) -> anyhow::Result<ExitCode> {
    let demo_receiver = if demo_sink {
        match DemoLoopbackReceiver::start().await {
            Ok(rx) => {
                println!(
                    "[ThrowBeam] Started in-process Loopback Demo Sink on {}",
                    rx.control_addr()
                );
                Some(rx)
            }
            Err(e) => {
                eprintln!("Error: failed to start Loopback Demo Sink: {e}");
                return Ok(ExitCode::from(1));
            }
        }
    } else {
        None
    };

    let device = if let Some(ref demo) = demo_receiver {
        demo.discovered_device()
    } else {
        match resolve_target_device_for_mode_async(target.as_deref(), audio_only, allow_non_lan)
            .await
        {
            Ok(d) => d,
            Err(e) => {
                eprintln!("Error: {e}");
                return Ok(ExitCode::from(1));
            }
        }
    };

    let effective_audio_only = audio_only || device.is_audio_only();
    let stream_mode = if effective_audio_only {
        SessionStreamMode::AudioOnly
    } else {
        SessionStreamMode::VideoAndAudio
    };

    println!(
        "[ThrowBeam] Target: '{}' ({}) at {}:{} | id={} | capability={} | statusFlags=0x{:X} | keepAliveStatsBody={}",
        device.name,
        device.model,
        device.ip,
        device.port,
        device.id,
        device.receiver_kind().label(),
        device.status_flags.bits(),
        device.keep_alive_send_stats_as_body
    );
    if !audio_only && device.is_audio_only() {
        println!(
            "[ThrowBeam] Target '{}' is an audio-only receiver; automatically selecting audio-only mode (no screen capture).",
            device.name
        );
    }

    let audio_target = parse_audio_app_selector(audio_app.as_deref());
    if effective_audio_only && audio_target.is_none() {
        eprintln!(
            "Error: audio-only casting requires an audio source (cannot combine with '--audio-app none')"
        );
        if let Some(demo) = demo_receiver {
            demo.shutdown().await;
        }
        return Ok(ExitCode::from(2));
    }

    let endpoint_alias = format!("{}:{}", device.ip, device.port);
    let mut vault_state: Option<(PathBuf, CredentialVault)> = None;
    let auth = if let Some(ref demo) = demo_receiver {
        println!("[ThrowBeam] Auth mode: Loopback Pair-Verify (V1-V4) with ephemeral demo keypair");
        AirPlay2Auth::PairedCredential(demo.paired_credential())
    } else if transient && !require_paired {
        println!("[ThrowBeam] Auth mode: Transient HAP SRP-6a (PIN 3939)");
        AirPlay2Auth::TransientPin3939
    } else {
        let vault_path = match resolve_cli_vault_path(cred_file.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error: {e}");
                return Ok(ExitCode::from(1));
            }
        };
        let vault = match CredentialVault::load(&vault_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!(
                    "Error: failed to load credential vault '{}': {e}",
                    vault_path.display()
                );
                return Ok(ExitCode::from(1));
            }
        };
        let stored = vault
            .get(&device.id)
            .or_else(|| vault.get(&endpoint_alias))
            .cloned();
        let chosen = match select_cli_auth_strategy(&device, stored, pin, transient, require_paired)
        {
            Ok(a) => a,
            Err(e) => {
                eprintln!("Error: {e}");
                return Ok(ExitCode::from(2));
            }
        };
        match &chosen {
            AirPlay2Auth::PairedCredential(_) => println!(
                "[ThrowBeam] Auth mode: Pair-Verify (V1-V4) using cached credentials from {}",
                vault_path.display()
            ),
            AirPlay2Auth::ExplicitPin(_) => println!(
                "[ThrowBeam] Auth mode: Explicit PIN Pair-Setup (M1-M6) -> Pair-Verify"
            ),
            AirPlay2Auth::TransientPin3939 => {
                println!("[ThrowBeam] Auth mode: Transient HAP SRP-6a (PIN 3939)")
            }
            AirPlay2Auth::InteractiveOnScreenPin if require_paired => println!(
                "[ThrowBeam] Auth mode: Verified pairing required (--require-paired); triggering POST /pair-pin-start..."
            ),
            AirPlay2Auth::InteractiveOnScreenPin => println!(
                "[ThrowBeam] Auth mode: Interactive on-screen PIN (POST /pair-pin-start)"
            ),
        }
        vault_state = Some((vault_path, vault));
        chosen
    };

    // Anchor a single shared CLOCK_MONOTONIC epoch for both capture and TokioAirPlay2Client
    let client_epoch = tokio::time::Instant::now();
    let clock_base = Arc::new(MonotonicClockBase::now());

    let target_audio_sr = device.preferred_realtime_sample_rate();
    let virtual_sink_description = {
        let trimmed = device.name.trim();
        (!trimmed.is_empty()).then(|| format!("ThrowBeam ({trimmed})"))
    };

    let mut pipeline = if effective_audio_only {
        let standalone_cfg = build_cli_audio_only_capture_config(
            audio_app.as_deref(),
            audio_target.clone(),
            virtual_sink_description.clone(),
            target_audio_sr,
        );
        println!(
            "[ThrowBeam] Starting standalone PipeWire audio-only pipeline (rate={target_audio_sr} Hz, audio={:?}, portal=bypassed)...",
            audio_target
        );
        match LinuxCastPipeline::start_audio_only(standalone_cfg, Arc::clone(&clock_base)).await {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ThrowBeam] Failed to start audio-only capture pipeline: {e}");
                if let Some(demo) = demo_receiver {
                    demo.shutdown().await;
                }
                return Ok(ExitCode::from(1));
            }
        }
    } else {
        let pipeline_cfg = LinuxCastPipelineConfig {
            capture_mode,
            audio_target: audio_target.clone(),
            audio_sample_rate: target_audio_sr,
            encoder_preference: encoder,
            fps,
            static_keepalive_interval: Duration::from_millis(100),
            override_canvas: None,
            use_restore_token: !no_restore_token,
            virtual_sink_description,
        };
        let pipeline_opts =
            LinuxCastPipelineOptions::with_quality(pipeline_cfg, quality).with_explicit_fps(true);

        println!(
            "[ThrowBeam] Starting Linux capture pipeline (quality={}, encoder={encoder:?}, fps={fps}, audio={:?}, rate={target_audio_sr} Hz)...",
            quality.as_str(),
            audio_target
        );
        match LinuxCastPipeline::start_with_options(pipeline_opts, None, Arc::clone(&clock_base))
            .await
        {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[ThrowBeam] Failed to start capture/encode pipeline: {e}");
                if let Some(demo) = demo_receiver {
                    demo.shutdown().await;
                }
                return Ok(ExitCode::from(1));
            }
        }
    };

    let (canvas_w, canvas_h) = pipeline.canvas_dimensions();
    if effective_audio_only {
        println!(
            "[ThrowBeam] Audio-only pipeline ready: mode=AudioOnly | rate={} Hz | silence_pacing={}",
            pipeline.audio_sample_rate(),
            pipeline.uses_silence_pacing()
        );
    } else {
        println!(
            "[ThrowBeam] Capture pipeline ready: backend={:?} ({}) | canvas={}x{} @ {} fps | quality={} | initial_bitrate={:.2} Mbps",
            pipeline.backend(),
            pipeline.encoder_label(),
            canvas_w,
            canvas_h,
            pipeline.fps(),
            pipeline.quality_preset().as_str(),
            pipeline.current_bitrate_bps() as f64 / 1_000_000.0
        );
    }

    let initial_timing_pref = TimingProtocolPreference::from_env();

    // Drive handshake to StreamingReady via pure sans-I/O TokioAirPlay2Client with automatic
    // timing fallback (NTP <-> PTP) and 15 s outer timeout (excluding interactive PIN entry).
    let connected = match connect_and_drive_cli_handshake(
        &device,
        auth,
        require_paired,
        stream_mode,
        initial_timing_pref,
        canvas_w,
        canvas_h,
        tv_boost,
        client_epoch,
        HandshakeTimeouts::DEFAULT,
        || {
            let dev_clone = device.clone();
            async move {
                tokio::task::spawn_blocking(move || prompt_on_screen_pin(&dev_clone))
                    .await
                    .map_err(|e| format!("PIN prompt task failed: {e}"))?
                    .map_err(|e| format!("PIN prompt failed: {e}"))
            }
        },
        |mut cred| {
            if let Some((ref vault_path, ref mut vault)) = vault_state {
                cred.device_name = device.name.clone();
                vault.put(cred.clone(), Some(&endpoint_alias));
                if device.id != cred.device_id {
                    vault.put(cred, Some(&device.id));
                }
                if let Err(e) = vault.save(vault_path) {
                    eprintln!(
                        "[ThrowBeam] Warning: failed to persist paired credentials to '{}': {e}",
                        vault_path.display()
                    );
                }
            }
        },
    )
    .await
    {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("[ThrowBeam] {msg}");
            pipeline.stop().await;
            if let Some(demo) = demo_receiver {
                demo.shutdown().await;
            }
            return Ok(ExitCode::from(1));
        }
    };

    let mut client = connected.client;
    let timing_summary = format_cli_timing_status(client.protocol());
    let auth_label = connected
        .auth_mode
        .or_else(|| client.protocol().auth_mode())
        .map_or("Unknown", SessionAuthMode::label);
    if effective_audio_only {
        let lead_ms = client
            .protocol()
            .audio_playout_lead_samples()
            .map_or(0, |s| {
                ((u64::from(s) * 1000) / u64::from(client.protocol().audio_sample_rate().max(1)))
                    as u32
            });
        let render_ms_str = client
            .protocol()
            .arrival_to_render_latency_ms()
            .map_or_else(|| "n/a".to_string(), |ms| format!("{ms}ms"));
        println!(
            "[ThrowBeam] Session ACTIVE (sans-I/O Tokio, Audio Only)! auth={} | audio={} | lead={}ms (render={}) | clockID=0x{:016X} | timing={} | eventPort={} | audioDataPort={} | audioCtrlPort={}",
            auth_label,
            client.protocol().negotiated_audio_codec().label(tv_boost),
            lead_ms,
            render_ms_str,
            client.protocol().clock_id(),
            timing_summary,
            connected.event_port,
            connected.audio_data_port,
            connected.audio_control_port
        );
    } else {
        println!(
            "[ThrowBeam] Session ACTIVE (sans-I/O Tokio)! auth={} | cipher={} | audio={} | clockID=0x{:016X} | timing={} | eventPort={} | audioDataPort={} | audioCtrlPort={} | videoDataPort={}",
            auth_label,
            connected.video_cipher.as_str(),
            client.protocol().negotiated_audio_codec().label(tv_boost),
            client.protocol().clock_id(),
            timing_summary,
            connected.event_port,
            connected.audio_data_port,
            connected.audio_control_port,
            connected.video_data_port
        );
    }

    // Reconcile PipeWire audio capture rate if receiver fell back from 48 kHz -> 44.1 kHz
    let negotiated_sr = client.protocol().audio_sample_rate();
    if pipeline.audio_sample_rate() != negotiated_sr {
        if let Err(e) = pipeline.set_audio_sample_rate(negotiated_sr).await {
            eprintln!(
                "[ThrowBeam] Warning: failed to switch PipeWire audio capture to {negotiated_sr} Hz: {e}"
            );
        }
    }

    // Drain any stale pre-`StreamingReady` audio/video frames accumulated during RTSP + cipher
    // probing and force an immediate IDR keyframe (pairing `CodecData` with that IDR's `pts_ns`).
    pipeline.reset_for_streaming_start();
    let mut cached_wifi = WifiLinkMetrics::read_from_proc();
    pipeline.telemetry().record_wifi(&cached_wifi);
    if !effective_audio_only {
        let initial_sample = AdaptiveBitrateSample {
            transport: SinkTransportStats::default(),
            rtt_us: None,
            wifi_signal_dbm: cached_wifi.has_wifi.then_some(cached_wifi.signal_dbm),
            wifi_link_quality: cached_wifi.has_wifi.then_some(cached_wifi.link_quality),
            dropped_video_frames: 0,
            send_queue_depth: 0,
            send_queue_capacity: 15,
        };
        pipeline.sync_abr_baseline(client.now_ns(), &initial_sample);
    }
    let mut awaiting_idr = !effective_audio_only;
    let mut last_sent_avcc: Option<Vec<u8>> = None;
    let mut seen_avcc_gen = 0u64;

    // Cooperative Ctrl-C handler that never cancels an in-flight TCP write inside flush_outputs()
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_sig = Arc::clone(&shutdown);
    let wake_video_on_ctrl_c = Arc::clone(pipeline.video_notify());
    let wake_audio_on_ctrl_c = Arc::clone(pipeline.audio_notify());
    let ctrl_c_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            shutdown_sig.store(true, Ordering::Release);
            wake_audio_on_ctrl_c.notify_one();
            wake_video_on_ctrl_c.notify_one();
        }
    });

    // Video session guard: inhibit desktop idle/sleep and monitor lock-screen transitions
    // (Audio-Only mode continues uninterrupted when the screen locks).
    let inhibit_guard = if !effective_audio_only {
        let guard = SessionInhibitGuard::acquire_best_effort(None, DEFAULT_INHIBIT_REASON).await;
        if guard.is_active() {
            println!(
                "[ThrowBeam] Session idle/sleep inhibit active via org.freedesktop.portal.Inhibit."
            );
        }
        guard
    } else {
        SessionInhibitGuard::inactive()
    };

    let stopped_by_screen_lock = Arc::new(AtomicBool::new(false));
    let lock_monitor = if !effective_audio_only && !allow_cast_while_locked {
        let monitor = ScreenLockMonitor::start(None).await;
        if monitor.is_active() {
            println!(
                "[ThrowBeam] Lock-screen privacy guard active (stops video casting automatically on screen lock)."
            );
        }
        monitor
    } else {
        if !effective_audio_only && allow_cast_while_locked {
            println!("[ThrowBeam] Lock-screen privacy guard disabled (--allow-cast-while-locked).");
        }
        ScreenLockMonitor::inactive()
    };

    let lock_task = if lock_monitor.is_active() {
        let mut lock_rx = lock_monitor.subscribe();
        let lock_shutdown = Arc::clone(&shutdown);
        let lock_flag = Arc::clone(&stopped_by_screen_lock);
        let wake_audio = Arc::clone(pipeline.audio_notify());
        let wake_video = Arc::clone(pipeline.video_notify());
        Some(tokio::spawn(async move {
            loop {
                match lock_rx.recv().await {
                    Ok(ScreenLockEvent::Locked) => {
                        lock_flag.store(true, Ordering::Release);
                        lock_shutdown.store(true, Ordering::Release);
                        wake_audio.notify_one();
                        wake_video.notify_one();
                        break;
                    }
                    Ok(ScreenLockEvent::Unlocked) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }))
    } else {
        None
    };

    if !effective_audio_only && !allow_cast_while_locked && lock_monitor.is_locked() {
        stopped_by_screen_lock.store(true, Ordering::Release);
        shutdown.store(true, Ordering::Release);
    }

    // Audio-Only MPRIS2 Now Playing watcher (metadata, sanitized PNG cover art & playback progress).
    let mpris_latest: Arc<std::sync::Mutex<Option<NowPlayingUpdate>>> =
        Arc::new(std::sync::Mutex::new(None));
    let mpris_task = if effective_audio_only && !no_metadata {
        let watcher = MprisWatcher::start().await;
        if watcher.is_active() {
            println!(
                "[ThrowBeam] MPRIS2 Now Playing watcher active (metadata, progress & sanitized local artwork)."
            );
            let slot = Arc::clone(&mpris_latest);
            let wake_audio = Arc::clone(pipeline.audio_notify());
            Some(tokio::spawn(async move {
                let mut watcher = watcher;
                while let Some(update) = watcher.next_update().await {
                    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(update);
                    wake_audio.notify_one();
                }
            }))
        } else {
            None
        }
    } else {
        if effective_audio_only && no_metadata {
            println!("[ThrowBeam] MPRIS2 Now Playing forwarding disabled (--no-metadata).");
        }
        None
    };
    let mut now_playing_state = CliNowPlayingState::default();

    let start_instant = tokio::time::Instant::now();
    let end_deadline = duration_secs.map(|s| start_instant + Duration::from_secs(s));
    let mut next_abr_at = start_instant + Duration::from_millis(500);
    let mut next_log_at = start_instant + Duration::from_secs(2);
    let telemetry = Arc::clone(pipeline.telemetry());
    let mut local_rng = OsRng;
    let mut audio_batch: Vec<AudioFrame> = Vec::with_capacity(32);

    let handle_cli_events = |events: Vec<SessionEvent>, shutdown_flag: &AtomicBool| {
        for ev in events {
            match ev {
                SessionEvent::AuthModeEstablished(mode) => {
                    println!("[ThrowBeam] Auth established: {}", mode.label());
                }
                SessionEvent::TimingNegotiated { mode, clock_id } => {
                    let proto = TimingProtocol::from_timing_mode(mode);
                    println!(
                        "[ThrowBeam] Timing protocol updated: {} ({mode:?}, clockID=0x{clock_id:016X})",
                        proto.label()
                    );
                }
                SessionEvent::Torndown => {
                    println!("[ThrowBeam] Receiver ended session cleanly.");
                    shutdown_flag.store(true, Ordering::Release);
                }
                _ => {}
            }
        }
    };

    if !shutdown.load(Ordering::Acquire) {
        if effective_audio_only {
            println!("[ThrowBeam] Streaming live lossless audio... Press Ctrl-C to stop.");
        } else {
            println!("[ThrowBeam] Streaming live capture... Press Ctrl-C to stop.");
        }
    }

    while !shutdown.load(Ordering::Acquire) {
        if !effective_audio_only && !allow_cast_while_locked && lock_monitor.is_locked() {
            stopped_by_screen_lock.store(true, Ordering::Release);
            shutdown.store(true, Ordering::Release);
            break;
        }
        if let Some(end) = end_deadline {
            if tokio::time::Instant::now() >= end {
                break;
            }
        }

        if effective_audio_only && !no_metadata {
            let pending_np = mpris_latest
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(update) = pending_np {
                forward_now_playing_update(
                    &mut client,
                    &mut now_playing_state,
                    &update,
                    &shutdown,
                    &handle_cli_events,
                )
                .await;
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
            }
        }

        // 1. Batch-enqueue up to 32 ready 7.98 ms audio frames with per-frame capture-spaced
        //    monotonic timestamps (bounded to <= 24 queued frames so 2048/4096-sample PipeWire
        //    quanta never trigger spurious drops or false >150 ms 0x90 resets) and flush UDP.
        throwbeam_core::consume_notify_permit(pipeline.audio_notify());
        if pipeline.audio_ring().len() > 24 {
            let dropped = pipeline.audio_ring().trim_oldest_keeping(8);
            if dropped > 0 {
                client.protocol_mut().notify_audio_frames_dropped(dropped);
            }
        }
        audio_batch.clear();
        while audio_batch.len() < 32 {
            let Some(af) = pipeline.audio_ring().try_pop() else {
                break;
            };
            audio_batch.push(af);
        }
        let audio_enqueued = audio_batch.len();
        let audio_frame_ns = client.protocol().audio_frame_duration_ns();
        let now_audio_ns = client.now_ns();
        for (idx, af) in audio_batch.drain(..).enumerate() {
            let rem_after = (audio_enqueued - 1 - idx) as u64;
            let frame_now_ns =
                now_audio_ns.saturating_sub(rem_after.saturating_mul(audio_frame_ns));
            if let Err(e) = client.protocol_mut().handle_input(
                frame_now_ns,
                throwbeam_core::ProtocolInput::EnqueueAudioFrame {
                    payload: &af.payload,
                    is_pcm_s16le: af.format == AudioFormat::PcmS16Le,
                },
                &mut local_rng,
            ) {
                eprintln!("[ThrowBeam] Audio framing error: {e}");
                shutdown.store(true, Ordering::Release);
                break;
            }
        }
        if audio_enqueued > 0 && !shutdown.load(Ordering::Acquire) {
            match client.flush_outputs_realtime().await {
                Ok(events) => {
                    if !events.is_empty() {
                        handle_cli_events(events, &shutdown);
                    }
                }
                Err(e) => {
                    eprintln!("[ThrowBeam] Audio send error: {e}");
                    shutdown.store(true, Ordering::Release);
                }
            }
            if !pipeline.audio_ring().is_empty() && !shutdown.load(Ordering::Acquire) {
                pipeline.audio_notify().notify_one();
            }
        }

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        // 2. Drain encoded AVCC video frames zero-copy in strict encode order via non-blocking
        //    `flush_outputs_realtime()` (bypassed entirely in audio-only mode).
        if !effective_audio_only {
            if !client.has_pending_video_tx() {
                throwbeam_core::consume_notify_permit(pipeline.video_notify());
            }
            let (_trimmed, needs_kf) = pipeline.video_ring().trim_for_low_latency(4, 12);
            if needs_kf {
                pipeline.request_keyframe();
                awaiting_idr = true;
            }
            let mut video_enqueued = 0usize;
            while video_enqueued < 4 && !client.has_pending_video_tx() {
                let now = client.now_ns();
                let popped_res = pipeline.video_ring().pop_with_slice(|desc, avcc_slice| {
                    if awaiting_idr && !desc.is_keyframe {
                        return Ok(false);
                    }
                    awaiting_idr = false;
                    if desc.width > 0 && desc.height > 0 {
                        client
                            .protocol_mut()
                            .set_source_dimensions(desc.width, desc.height);
                    }
                    if desc.is_keyframe {
                        if let Some(avcc) = pipeline.latest_avcc_if_changed(&mut seen_avcc_gen) {
                            last_sent_avcc = Some(avcc);
                        } else if last_sent_avcc.is_none() {
                            last_sent_avcc = pipeline.latest_avcc_record();
                        }
                        if let Some(avcc) = last_sent_avcc.as_deref() {
                            client.protocol_mut().send_codec_data_for_pts(
                                now,
                                desc.pts_ns,
                                avcc,
                            )?;
                        }
                    }
                    client
                        .protocol_mut()
                        .handle_input(
                            now,
                            throwbeam_core::ProtocolInput::EnqueueVideoFrame {
                                payload: avcc_slice,
                                is_keyframe: desc.is_keyframe,
                                pts_ns: desc.pts_ns,
                                width: desc.width,
                                height: desc.height,
                            },
                            &mut local_rng,
                        )
                        .map(|()| true)
                });
                match popped_res {
                    Some(Ok(true)) => {
                        video_enqueued += 1;
                        match client.flush_outputs_realtime().await {
                            Ok(events) => {
                                if !events.is_empty() {
                                    handle_cli_events(events, &shutdown);
                                    if shutdown.load(Ordering::Acquire) {
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("[ThrowBeam] Video send error: {e}");
                                shutdown.store(true, Ordering::Release);
                                break;
                            }
                        }
                        if !pipeline.audio_ring().is_empty() && !shutdown.load(Ordering::Acquire) {
                            if pipeline.audio_ring().len() > 24 {
                                let dropped = pipeline.audio_ring().trim_oldest_keeping(8);
                                if dropped > 0 {
                                    client.protocol_mut().notify_audio_frames_dropped(dropped);
                                }
                            }
                            audio_batch.clear();
                            while audio_batch.len() < 32 {
                                let Some(af) = pipeline.audio_ring().try_pop() else {
                                    break;
                                };
                                audio_batch.push(af);
                            }
                            let inter_a = audio_batch.len();
                            let inter_frame_ns = client.protocol().audio_frame_duration_ns();
                            let now_a = client.now_ns();
                            for (idx, af) in audio_batch.drain(..).enumerate() {
                                let rem_after = (inter_a - 1 - idx) as u64;
                                let frame_now_ns =
                                    now_a.saturating_sub(rem_after.saturating_mul(inter_frame_ns));
                                if let Err(e) = client.protocol_mut().handle_input(
                                    frame_now_ns,
                                    throwbeam_core::ProtocolInput::EnqueueAudioFrame {
                                        payload: &af.payload,
                                        is_pcm_s16le: af.format == AudioFormat::PcmS16Le,
                                    },
                                    &mut local_rng,
                                ) {
                                    eprintln!("[ThrowBeam] Audio framing error: {e}");
                                    shutdown.store(true, Ordering::Release);
                                    break;
                                }
                            }
                            if inter_a > 0 && !shutdown.load(Ordering::Acquire) {
                                match client.flush_outputs_realtime().await {
                                    Ok(evs) => {
                                        if !evs.is_empty() {
                                            handle_cli_events(evs, &shutdown);
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("[ThrowBeam] Audio send error: {e}");
                                        shutdown.store(true, Ordering::Release);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Some(Ok(false)) => {
                        pipeline.request_keyframe();
                    }
                    Some(Err(e)) => {
                        eprintln!("[ThrowBeam] Video frame framing error: {e}");
                        shutdown.store(true, Ordering::Release);
                        break;
                    }
                    None => break,
                }
            }
            if !pipeline.video_ring().is_empty()
                && !client.has_pending_video_tx()
                && !shutdown.load(Ordering::Acquire)
            {
                pipeline.video_notify().notify_one();
            }
        }

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        // 3. Closed-loop Adaptive Bitrate (ABR) tick at 2 Hz (`500 ms`) in video mode
        let now_inst = tokio::time::Instant::now();
        if !effective_audio_only && now_inst >= next_abr_at {
            let v_stats = client.protocol().video_stats();
            let a_stats = client.protocol().audio_stats();
            let fb_count = client.protocol().rtsp().map_or(0, |r| r.feedback_count());
            let sample = AdaptiveBitrateSample {
                transport: SinkTransportStats {
                    video_frames_sent: v_stats.frames_sent,
                    video_keyframes_sent: v_stats.keyframes_sent,
                    video_bytes_sent: v_stats.bytes_sent,
                    audio_packets_sent: a_stats.packets_sent,
                    audio_nacks_received: a_stats.nacks_received,
                    audio_retransmits_sent: a_stats.retransmits_sent,
                    avg_write_latency_us: v_stats.avg_write_latency_us,
                    heartbeats_sent: fb_count,
                },
                rtt_us: None,
                wifi_signal_dbm: cached_wifi.has_wifi.then_some(cached_wifi.signal_dbm),
                wifi_link_quality: cached_wifi.has_wifi.then_some(cached_wifi.link_quality),
                dropped_video_frames: telemetry.ring_overruns.load(Ordering::Relaxed),
                send_queue_depth: pipeline.video_ring().len() as u32,
                send_queue_capacity: 15,
            };
            if let Some(new_bps) = pipeline.observe_transport_stats(client.now_ns(), &sample) {
                let abr_state = pipeline.abr_state();
                println!(
                    "[ThrowBeam] ABR adjusted bitrate -> {:.2} Mbps (preset={}, congestion={}, adjustments={})",
                    new_bps as f64 / 1_000_000.0,
                    abr_state.preset.as_str(),
                    abr_state.congestion_level.as_str(),
                    abr_state.adjustments_count
                );
            }
            next_abr_at = now_inst + Duration::from_millis(500);
        }

        // 4. Periodic 2-second telemetry log & EngineTelemetry sync
        if now_inst >= next_log_at {
            cached_wifi = WifiLinkMetrics::read_from_proc();
            telemetry.record_wifi(&cached_wifi);

            let v_stats = client.protocol().video_stats();
            let a_stats = client.protocol().audio_stats();
            let fb_count = client.protocol().rtsp().map_or(0, |r| r.feedback_count());
            let (audio_links, audio_peak) = pipeline.audio_links_and_peak();
            telemetry
                .video_frames_sent
                .store(v_stats.frames_sent, Ordering::Relaxed);
            telemetry
                .video_bytes_sent
                .store(v_stats.bytes_sent, Ordering::Relaxed);
            telemetry
                .audio_packets_sent
                .store(a_stats.packets_sent, Ordering::Relaxed);
            telemetry
                .audio_nacks_received
                .store(a_stats.nacks_received, Ordering::Relaxed);
            telemetry
                .audio_retransmits_sent
                .store(a_stats.retransmits_sent, Ordering::Relaxed);
            telemetry
                .feedback_heartbeats_sent
                .store(fb_count, Ordering::Relaxed);
            telemetry
                .audio_active_links
                .store(audio_links, Ordering::Relaxed);
            telemetry
                .audio_peak_level_permille
                .store(audio_peak, Ordering::Relaxed);

            let snap = telemetry.snapshot();
            let timing_str = format_cli_timing_status(client.protocol());
            if effective_audio_only {
                println!(
                    "[ThrowBeam] Live [Audio Only] | audio={} ({} Hz) | a_pkts={} nacks={} retx={} silence_pad={} | feedback={} | timing={}",
                    client.protocol().negotiated_audio_codec().label(tv_boost),
                    pipeline.audio_sample_rate(),
                    snap.audio_packets_sent,
                    snap.audio_nacks_received,
                    snap.audio_retransmits_sent,
                    pipeline.audio_silence_frames_emitted(),
                    snap.feedback_heartbeats_sent,
                    timing_str
                );
            } else {
                println!(
                    "[ThrowBeam] Live | {}x{} ({:?}) | bitrate={:.2}/{:.2} Mbps (preset={}, abr={}, adj={}) | v_frames={} (static_rep={}) enc_avg={}us | a_pkts={} nacks={} retx={} | feedback={} | timing={} | overruns={}",
                    snap.canvas_width,
                    snap.canvas_height,
                    pipeline.backend(),
                    snap.current_bitrate_bps as f64 / 1_000_000.0,
                    snap.target_bitrate_bps as f64 / 1_000_000.0,
                    pipeline.quality_preset().as_str(),
                    snap.congestion_level().as_str(),
                    snap.abr_adjustments_count,
                    snap.video_frames_sent,
                    snap.static_keepalive_frames,
                    snap.avg_encode_latency_us,
                    snap.audio_packets_sent,
                    snap.audio_nacks_received,
                    snap.audio_retransmits_sent,
                    snap.feedback_heartbeats_sent,
                    timing_str,
                    snap.ring_overruns
                );
            }
            next_log_at = now_inst + Duration::from_secs(2);
        }

        let mut next_periodic = next_log_at;
        if !effective_audio_only {
            next_periodic = next_periodic.min(next_abr_at);
        }
        let ext_deadline = match end_deadline {
            Some(end) => Some(end.min(next_periodic)),
            None => Some(next_periodic),
        };

        match client
            .step_with_notifiers(
                pipeline.audio_notify(),
                pipeline.video_notify(),
                ext_deadline,
            )
            .await
        {
            Ok(ClientStepWake::Events(events)) => {
                handle_cli_events(events, &shutdown);
            }
            Ok(
                ClientStepWake::AudioNotified
                | ClientStepWake::VideoNotified
                | ClientStepWake::ExternalDeadline,
            ) => {}
            Err(e) => {
                eprintln!("[ThrowBeam] Transport loop error: {e}");
                break;
            }
        }
    }

    ctrl_c_task.abort();
    if let Some(task) = lock_task {
        task.abort();
    }
    if let Some(task) = mpris_task {
        task.abort();
    }
    if stopped_by_screen_lock.load(Ordering::Acquire) {
        println!(
            "[ThrowBeam] Screen locked (or session ending) — stopped video casting cleanly to protect lock-screen privacy."
        );
    }

    println!("[ThrowBeam] Shutting down: sending TEARDOWN...");
    best_effort_teardown(&mut client, Duration::from_secs(2)).await;

    let v_stats = client.protocol().video_stats();
    let a_stats = client.protocol().audio_stats();
    let final_timing = format_cli_timing_status(client.protocol());
    let snap = telemetry.snapshot();
    let silence_padded = pipeline.audio_silence_frames_emitted();
    pipeline.stop().await;
    lock_monitor.stop().await;
    inhibit_guard.release().await;

    if let Some(demo) = demo_receiver {
        let demo_snap = demo.stats().snapshot();
        println!(
            "[ThrowBeam] Loopback Demo Sink verified: rx_v_frames={} (kf={}), rx_v_bytes={}, rx_a_pkts={}, rx_feedback={}, rx_teardowns={}",
            demo_snap.video_frames_received,
            demo_snap.video_keyframes_received,
            demo_snap.video_bytes_received,
            demo_snap.audio_packets_received,
            demo_snap.feedback_heartbeats_received,
            demo_snap.teardowns_received
        );
        demo.shutdown().await;
    }

    if effective_audio_only {
        println!(
            "[ThrowBeam] Cast shutdown complete! Summary: mode=AudioOnly, a_pkts={}, nacks={}, retx={}, silence_pad={}, timing={}",
            a_stats.packets_sent,
            a_stats.nacks_received,
            a_stats.retransmits_sent,
            silence_padded,
            final_timing
        );
    } else {
        println!(
            "[ThrowBeam] Cast shutdown complete! Summary: v_frames={}, v_bytes={}, static_repeats={}, enc_avg_us={}, bitrate_mbps={:.2}, abr_adj={}, a_pkts={}, nacks={}, retx={}, timing={}, overruns={}",
            v_stats.frames_sent,
            v_stats.bytes_sent,
            snap.static_keepalive_frames,
            snap.avg_encode_latency_us,
            snap.current_bitrate_bps as f64 / 1_000_000.0,
            snap.abr_adjustments_count,
            a_stats.packets_sent,
            a_stats.nacks_received,
            a_stats.retransmits_sent,
            final_timing,
            snap.ring_overruns
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let _ = harden_process_runtime();
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Fatal error: {e:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Instant;

    #[test]
    fn test_cli_arg_parsing() {
        let args = vec![
            "discover".to_string(),
            "--timeout-ms".to_string(),
            "1500".to_string(),
            "--direct-ip".to_string(),
            "192.0.2.99:7000".to_string(),
            "--json".to_string(),
        ];
        let parsed = parse_cli_args(&args).expect("parse discover args");
        assert_eq!(
            parsed,
            CliCommand::Discover {
                timeout_ms: 1500,
                direct_ip: Some("192.0.2.99:7000".to_string()),
                parse_features: None,
                json_output: true,
                allow_non_lan: false,
            }
        );

        let pair_args = vec![
            "pair".to_string(),
            "--target".to_string(),
            "192.0.2.55:7000".to_string(),
            "--pin".to_string(),
            "4821".to_string(),
            "--transient".to_string(),
            "--cred-file".to_string(),
            "/tmp/test-creds.json".to_string(),
        ];
        assert_eq!(
            parse_cli_args(&pair_args).expect("parse pair args"),
            CliCommand::Pair {
                target: Some("192.0.2.55:7000".to_string()),
                pin: Some("4821".to_string()),
                transient: true,
                cred_file: Some("/tmp/test-creds.json".to_string()),
                allow_non_lan: false,
            }
        );

        let tp_args = vec![
            "test-pattern".to_string(),
            "--target".to_string(),
            "192.0.2.55:7000".to_string(),
            "--duration-secs".to_string(),
            "8".to_string(),
            "--fps".to_string(),
            "20".to_string(),
            "--transient".to_string(),
        ];
        assert_eq!(
            parse_cli_args(&tp_args).expect("parse test-pattern args"),
            CliCommand::TestPattern {
                target: Some("192.0.2.55:7000".to_string()),
                demo_sink: false,
                duration_secs: 8,
                fps: 20,
                width: 320,
                height: 192,
                pattern: "color-bars".to_string(),
                audio: "tone".to_string(),
                pin: None,
                transient: true,
                require_paired: false,
                allow_non_lan: false,
                cred_file: None,
                tv_boost: false,
            }
        );

        let tp_demo_args = vec![
            "test-pattern".to_string(),
            "--demo-sink".to_string(),
            "--duration-secs".to_string(),
            "1".to_string(),
        ];
        assert_eq!(
            parse_cli_args(&tp_demo_args).expect("parse demo-sink test-pattern args"),
            CliCommand::TestPattern {
                target: None,
                demo_sink: true,
                duration_secs: 1,
                fps: 15,
                width: 320,
                height: 192,
                pattern: "color-bars".to_string(),
                audio: "tone".to_string(),
                pin: None,
                transient: false,
                require_paired: false,
                allow_non_lan: false,
                cred_file: None,
                tv_boost: false,
            }
        );

        let tp_1080p_args = vec![
            "test-pattern".to_string(),
            "--width".to_string(),
            "1920".to_string(),
            "--height".to_string(),
            "1080".to_string(),
            "--fps".to_string(),
            "60".to_string(),
            "--duration-secs".to_string(),
            "10".to_string(),
            "--audio".to_string(),
            "none".to_string(),
            "--tv-boost".to_string(),
        ];
        assert_eq!(
            parse_cli_args(&tp_1080p_args).expect("parse 1080p60 test-pattern args"),
            CliCommand::TestPattern {
                target: None,
                demo_sink: false,
                duration_secs: 10,
                fps: 60,
                width: 1920,
                height: 1080,
                pattern: "color-bars".to_string(),
                audio: "none".to_string(),
                pin: None,
                transient: false,
                require_paired: false,
                allow_non_lan: false,
                cred_file: None,
                tv_boost: true,
            }
        );

        let cast_args = vec![
            "cast".to_string(),
            "--target".to_string(),
            "192.0.2.55:7000".to_string(),
            "--window".to_string(),
            "--audio-app".to_string(),
            "firefox".to_string(),
            "--encoder".to_string(),
            "vaapi".to_string(),
            "--fps".to_string(),
            "60".to_string(),
            "--duration-secs".to_string(),
            "15".to_string(),
            "--tv-boost".to_string(),
        ];
        assert_eq!(
            parse_cli_args(&cast_args).expect("parse cast args"),
            CliCommand::Cast {
                target: Some("192.0.2.55:7000".to_string()),
                demo_sink: false,
                capture_mode: CaptureTargetMode::SingleWindow {
                    window_id: 0,
                    app_id: None,
                    title_hint: None,
                    isolate_app_audio: false,
                },
                audio_app: Some("firefox".to_string()),
                fps: 60,
                quality: StreamQualityPreset::Auto,
                audio_only: false,
                encoder: EncoderPreference::VaApi,
                duration_secs: Some(15),
                pin: None,
                transient: false,
                require_paired: false,
                allow_non_lan: false,
                no_metadata: false,
                allow_cast_while_locked: false,
                cred_file: None,
                no_restore_token: false,
                tv_boost: true,
            }
        );

        let demo_args = vec![
            "cast".to_string(),
            "--demo-sink".to_string(),
            "--monitor".to_string(),
        ];
        assert_eq!(
            parse_cli_args(&demo_args).expect("parse demo-sink cast args"),
            CliCommand::Cast {
                target: None,
                demo_sink: true,
                capture_mode: CaptureTargetMode::PrimaryMonitor { connector: None },
                audio_app: None,
                fps: 60,
                quality: StreamQualityPreset::Auto,
                audio_only: false,
                encoder: EncoderPreference::Auto,
                duration_secs: None,
                pin: None,
                transient: false,
                require_paired: false,
                allow_non_lan: false,
                no_metadata: false,
                allow_cast_while_locked: false,
                cred_file: None,
                no_restore_token: false,
                tv_boost: false,
            }
        );

        // --quality 1080p30 sets fps=30 unless --fps is explicitly supplied
        let q30_args = vec![
            "cast".to_string(),
            "--quality".to_string(),
            "1080p30".to_string(),
        ];
        assert!(matches!(
            parse_cli_args(&q30_args).expect("parse --quality 1080p30"),
            CliCommand::Cast {
                quality: StreamQualityPreset::FullHd30,
                fps: 30,
                audio_only: false,
                ..
            }
        ));

        let q30_explicit_fps = vec![
            "cast".to_string(),
            "-q".to_string(),
            "1080p30".to_string(),
            "--fps".to_string(),
            "24".to_string(),
        ];
        assert!(matches!(
            parse_cli_args(&q30_explicit_fps).expect("parse -q 1080p30 --fps 24"),
            CliCommand::Cast {
                quality: StreamQualityPreset::FullHd30,
                fps: 24,
                ..
            }
        ));

        let q720_args = vec![
            "cast".to_string(),
            "--quality".to_string(),
            "720p60".to_string(),
            "--audio-only".to_string(),
        ];
        assert!(matches!(
            parse_cli_args(&q720_args).expect("parse --quality 720p60 --audio-only"),
            CliCommand::Cast {
                quality: StreamQualityPreset::Hd60,
                fps: 60,
                audio_only: true,
                ..
            }
        ));

        let bad_q = parse_cli_args(&[
            "cast".to_string(),
            "--quality".to_string(),
            "4k120".to_string(),
        ])
        .expect_err("reject invalid --quality");
        assert!(bad_q.contains("invalid --quality"));

        let conflict_audio = parse_cli_args(&[
            "cast".to_string(),
            "--audio-only".to_string(),
            "--audio-app".to_string(),
            "none".to_string(),
        ])
        .expect_err("reject --audio-only + --audio-app none");
        assert!(conflict_audio.contains("--audio-only"));

        let nvenc_args = vec![
            "cast".to_string(),
            "--encoder".to_string(),
            "nvenc".to_string(),
        ];
        assert!(matches!(
            parse_cli_args(&nvenc_args).expect("parse nvenc encoder arg"),
            CliCommand::Cast {
                encoder: EncoderPreference::Nvenc,
                ..
            }
        ));

        let x264_args = vec![
            "cast".to_string(),
            "--encoder".to_string(),
            "x264".to_string(),
        ];
        assert!(matches!(
            parse_cli_args(&x264_args).expect("parse x264 encoder arg"),
            CliCommand::Cast {
                encoder: EncoderPreference::X264,
                ..
            }
        ));

        let doctor_args = vec![
            "doctor".to_string(),
            "--bundle".to_string(),
            "--json".to_string(),
        ];
        assert_eq!(
            parse_cli_args(&doctor_args).expect("parse doctor args"),
            CliCommand::Doctor {
                bundle: true,
                json_output: true,
            }
        );

        assert_eq!(parse_audio_app_selector(Some("none")), None);
        assert_eq!(
            parse_audio_app_selector(Some("4242")),
            Some(AudioIsolationTarget::ApplicationProcess {
                pid: 4242,
                binary_name: None,
            })
        );
        assert_eq!(
            parse_audio_app_selector(Some("Spotify")),
            Some(AudioIsolationTarget::ApplicationProcess {
                pid: 0,
                binary_name: Some("Spotify".to_string()),
            })
        );
    }

    #[test]
    fn test_format_discovered_devices_table() {
        let dev = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
            7000,
            &[
                "deviceid=AA:BB:CC:DD:EE:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        let table = format_discovered_devices_table(&[dev]);
        assert!(table.contains("AA:BB:CC:DD:EE:01"));
        assert!(table.contains("Living Room"));
        assert!(table.contains("AppleTV11,1"));
        assert!(table.contains("0x3C177FDE4A7FDFD5"));
    }

    #[test]
    fn test_cli_discovery_and_target_resolution_exclude_macos_receivers() {
        // MacBook with lexicographically earlier MAC ("00:11:...") than receiver ("AA:BB:...")
        let macbook = DiscoveredDevice::from_txt(
            "Test-Laptop",
            Some("Test-Laptop.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62)),
            7000,
            &[
                "deviceid=00:11:22:33:44:55".to_string(),
                "features=0x4A7FDFD5,0x38176FDE".to_string(),
                "model=Mac14,2".to_string(),
            ],
        );
        let apple_tv = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            7000,
            &[
                "deviceid=AA:BB:CC:DD:EE:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );

        // 1. Auto-discovery skips the lower-MAC MacBook and chooses the Apple TV
        let chosen = select_auto_discovered_target(vec![macbook.clone(), apple_tv.clone()])
            .expect("select Apple TV over MacBook");
        assert_eq!(chosen.id, "AA:BB:CC:DD:EE:01");
        assert_eq!(chosen.model, "AppleTV11,1");

        // 2. Auto-discovery fails cleanly when only macOS receivers are on the LAN
        let err = select_auto_discovered_target(vec![macbook.clone()])
            .expect_err("reject MacBook-only LAN");
        assert!(err.contains("macOS computers are excluded"));

        // 3. Explicit --target validation rejects macOS receivers and accepts Apple TV / Demo sink
        let target_err =
            validate_cli_target_device(macbook.clone()).expect_err("reject explicit macOS target");
        assert!(target_err.contains("macOS computer"));
        assert!(!target_err.to_ascii_lowercase().contains("airplay"));
        assert!(validate_cli_target_device(apple_tv.clone()).is_ok());

        // 4. `throwbeam-cli discover` filters out macOS computers cleanly
        let filtered = filter_cli_discovered_devices(vec![macbook, apple_tv], None);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "Living Room");
    }

    #[test]
    fn test_cli_combine_avahi_and_mdns_backends() {
        use std::net::Ipv6Addr;

        let mut avahi_tv = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            7000,
            &[
                "deviceid=aa:bb:cc:dd:ee:01".to_string(),
                "features=0x200".to_string(),
                "model=AppleTV11,1".to_string(),
                "srcvers=1005.13.2".to_string(),
            ],
        );
        avahi_tv.features = AirPlayFeatures(AirPlayFeatures::AUDIO);

        let mdns_tv = DiscoveredDevice::from_txt(
            "Wireless Display",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            7000,
            &[
                "deviceid=AABBCCDDEE01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
            ],
        );

        let mac_avahi = DiscoveredDevice::from_txt(
            "Office Mac",
            Some("Office-Mac.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62)),
            7000,
            &[
                "deviceid=AA:BB:CC:DD:EE:02".to_string(),
                "features=0x4A7FDFD5,0x38176FDE".to_string(),
                "model=Mac14,2".to_string(),
            ],
        );

        let merged =
            combine_cli_discovery_backends(Ok(vec![mdns_tv]), Ok(vec![avahi_tv, mac_avahi]))
                .expect("combined CLI discovery succeeds");
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, "AA:BB:CC:DD:EE:01");
        assert_eq!(merged[0].name, "Living Room");
        assert_eq!(merged[0].model, "AppleTV11,1");
        assert_eq!(merged[0].ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert!(merged[0].features.supports_screen_mirroring());
        assert_eq!(merged[0].source_version.as_deref(), Some("1005.13.2"));

        // Single backend error does not fail discovery
        let partial = combine_cli_discovery_backends(
            Err(CoreError::Network("mdns blocked".to_string())),
            Ok(Vec::new()),
        )
        .expect("one healthy backend succeeds");
        assert!(partial.is_empty());

        // Both failing surfaces an error
        let err = combine_cli_discovery_backends(
            Err(CoreError::Network("mdns blocked".to_string())),
            Err(CoreError::Network("avahi offline".to_string())),
        )
        .expect_err("both failing must error");
        assert!(err.contains("mdns blocked"));
        assert!(err.contains("avahi offline"));

        // Preserves primary screen-mirroring control port/name/IP against secondary authoritative record
        let mut primary = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
            7000,
            &[
                "deviceid=AA:BB:CC:DD:EE:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        let secondary = DiscoveredDevice::from_txt(
            "Secondary Alias",
            Some("Secondary.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
            49152,
            &[
                "deviceid=AA:BB:CC:DD:EE:01".to_string(),
                "features=0x200".to_string(),
                "srcvers=1005.13.2".to_string(),
            ],
        );
        merge_richer_device(&mut primary, &secondary);
        assert_eq!(primary.name, "Living Room");
        assert_eq!(primary.host_name, "Living-Room.local");
        assert_eq!(primary.ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(primary.port, 7000);
        assert_eq!(primary.source_version.as_deref(), Some("1005.13.2"));
    }

    #[test]
    fn test_cli_direct_ip_discover_bypasses_mdns_timeout() {
        use std::collections::BTreeMap;
        use throwbeam_core::{encode_bplist, BplistValue};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock GET /info listener");
            let addr = listener.local_addr().expect("listener addr");

            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept probe");
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf).await;

                let mut dict = BTreeMap::new();
                dict.insert(
                    "deviceID".to_string(),
                    BplistValue::String("AA:BB:CC:DD:EE:01".to_string()),
                );
                dict.insert(
                    "name".to_string(),
                    BplistValue::String("Living Room".to_string()),
                );
                dict.insert(
                    "model".to_string(),
                    BplistValue::String("AppleTV11,1".to_string()),
                );
                dict.insert(
                    "features".to_string(),
                    BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
                );
                let body = encode_bplist(&BplistValue::Dict(dict));
                let header = format!(
                    "RTSP/1.0 200 OK\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            });

            let start = Instant::now();
            let addr_str = addr.to_string();
            let devices = run_discover_async(Duration::from_secs(5), Some(&addr_str), false)
                .await
                .expect("direct-ip probe succeeds");
            let elapsed = start.elapsed();

            server.await.expect("mock server task");
            assert_eq!(devices.len(), 1);
            assert_eq!(devices[0].name, "Living Room");
            assert_eq!(devices[0].model, "AppleTV11,1");
            assert!(
                elapsed < Duration::from_secs(1),
                "direct-ip discover must NOT wait on mDNS timeout (took {elapsed:?})"
            );
        });
    }

    #[test]
    fn test_cli_handshake_stalled_ntp_falls_back_to_ptp_and_respects_pin_pause() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");

        rt.block_on(async {
            // 1. Stalled NtpWithPtpFallback attempt #1 -> automatic PtpOnly retry recovers against DemoLoopbackReceiver
            let demo = DemoLoopbackReceiver::start()
                .await
                .expect("start demo receiver");
            let demo_addr = demo.control_addr();
            let mut dev = demo.discovered_device();

            let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
            dev.port = proxy.local_addr().expect("proxy addr").port();

            let accepted = Arc::new(AtomicUsize::new(0));
            let accepted_bg = Arc::clone(&accepted);
            let proxy_task = tokio::spawn(async move {
                let mut held = Vec::new();
                loop {
                    let Ok((mut inbound, _)) = proxy.accept().await else {
                        break;
                    };
                    let idx = accepted_bg.fetch_add(1, Ordering::AcqRel) + 1;
                    if idx == 1 {
                        let mut buf = [0u8; 512];
                        let _ =
                            tokio::time::timeout(Duration::from_millis(20), inbound.read(&mut buf))
                                .await;
                        held.push(inbound);
                    } else {
                        if let Ok(mut upstream) = TcpStream::connect(demo_addr).await {
                            let _ =
                                tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                        }
                        break;
                    }
                }
                drop(held);
            });

            let connected = connect_and_drive_cli_handshake(
                &dev,
                AirPlay2Auth::PairedCredential(demo.paired_credential()),
                false,
                SessionStreamMode::VideoAndAudio,
                TimingProtocolPreference::NtpWithPtpFallback,
                1920,
                1080,
                false,
                tokio::time::Instant::now(),
                HandshakeTimeouts {
                    ntp_stall_fallback: Duration::from_millis(120),
                    outer_connecting: Duration::from_secs(4),
                    fallback_teardown: Duration::from_millis(50),
                    ..HandshakeTimeouts::DEFAULT
                },
                || async { Ok("0000".to_string()) },
                |_| {},
            )
            .await
            .expect("CLI handshake recovers via PTP fallback");

            assert!(connected.fell_back_to_ptp);
            assert!(connected.client.protocol().config().paired_at_unix > 0);
            assert_eq!(
                connected.client.protocol().config().timing_protocol,
                TimingProtocolPreference::PtpOnly
            );
            assert_eq!(accepted.load(Ordering::Acquire), 2);
            drop(connected);
            let _ = tokio::time::timeout(Duration::from_secs(1), proxy_task).await;
            demo.shutdown().await;

            // 2. Interactive PIN prompt longer than outer timeout pauses budget cleanly
            let pin_listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind pin listener");
            let pin_port = pin_listener.local_addr().expect("pin addr").port();
            let saw_m1 = Arc::new(AtomicBool::new(false));
            let saw_m1_bg = Arc::clone(&saw_m1);
            let pin_server = tokio::spawn(async move {
                let Ok((mut stream, _)) = pin_listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if String::from_utf8_lossy(&buf[..n]).contains("/pair-pin-start") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
                let mut m1_buf = [0u8; 1024];
                if let Ok(Ok(len)) =
                    tokio::time::timeout(Duration::from_secs(2), stream.read(&mut m1_buf)).await
                {
                    if len > 0 && String::from_utf8_lossy(&m1_buf[..len]).contains("/pair-setup") {
                        saw_m1_bg.store(true, Ordering::Release);
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            });

            let pin_dev = DiscoveredDevice::from_txt(
                "Living Room",
                Some("Living-Room.local."),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                pin_port,
                &[
                    "deviceid=02:AA:BB:CC:DD:04".to_string(),
                    "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                    "model=AppleTV11,1".to_string(),
                ],
            );

            let err = connect_and_drive_cli_handshake(
                &pin_dev,
                AirPlay2Auth::InteractiveOnScreenPin,
                false,
                SessionStreamMode::VideoAndAudio,
                TimingProtocolPreference::NtpWithPtpFallback,
                1920,
                1080,
                false,
                tokio::time::Instant::now(),
                HandshakeTimeouts {
                    ntp_stall_fallback: Duration::from_millis(80),
                    outer_connecting: Duration::from_millis(180),
                    fallback_teardown: Duration::from_millis(30),
                    ..HandshakeTimeouts::DEFAULT
                },
                || async {
                    // Sleep LONGER than outer_connecting (180 ms) to verify PIN pause!
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok("4821".to_string())
                },
                |_| {},
            )
            .await
            .err()
            .expect("stalled post-M1 handshake should time out cleanly");

            assert!(saw_m1.load(Ordering::Acquire));
            assert!(err.to_ascii_lowercase().contains("timed out"));
            assert!(!err.to_ascii_lowercase().contains("airplay"));
            pin_server.abort();
        });
    }

    #[test]
    fn test_cli_pair_only_respects_pin_pause_and_transient_m1() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");

        rt.block_on(async {
            // 1. Interactive pair_only pauses timeout budget during PIN entry and submits M1
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind pair_only listener");
            let port = listener.local_addr().expect("pair_only addr").port();
            let saw_m1 = Arc::new(AtomicBool::new(false));
            let saw_m1_bg = Arc::clone(&saw_m1);
            let server = tokio::spawn(async move {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if String::from_utf8_lossy(&buf[..n]).contains("/pair-pin-start") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
                let mut m1_buf = [0u8; 1024];
                if let Ok(Ok(len)) =
                    tokio::time::timeout(Duration::from_secs(2), stream.read(&mut m1_buf)).await
                {
                    if len > 0 && String::from_utf8_lossy(&m1_buf[..len]).contains("/pair-setup") {
                        saw_m1_bg.store(true, Ordering::Release);
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            });

            let dev = DiscoveredDevice::from_txt(
                "Living Room",
                Some("Living-Room.local."),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port,
                &[
                    "deviceid=02:AA:BB:CC:DD:05".to_string(),
                    "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                    "model=AppleTV11,1".to_string(),
                ],
            );

            let err = drive_cli_pair_only(
                &dev,
                AirPlay2Auth::InteractiveOnScreenPin,
                Duration::from_millis(160),
                || async {
                    tokio::time::sleep(Duration::from_millis(280)).await;
                    Ok("4821".to_string())
                },
            )
            .await
            .expect_err("stalled post-M1 pair_only must time out cleanly");

            assert!(saw_m1.load(Ordering::Acquire));
            assert!(err.to_ascii_lowercase().contains("timed out"));
            assert!(!err.to_ascii_lowercase().contains("airplay"));
            server.abort();

            // 2. Transient pair_only immediately dispatches /pair-setup M1 without /pair-pin-start
            let t_listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind transient listener");
            let t_port = t_listener.local_addr().expect("transient addr").port();
            let saw_transient_m1 = Arc::new(AtomicBool::new(false));
            let saw_transient_bg = Arc::clone(&saw_transient_m1);
            let t_server = tokio::spawn(async move {
                let Ok((mut stream, _)) = t_listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                if let Ok(Ok(len)) =
                    tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await
                {
                    let req = String::from_utf8_lossy(&buf[..len]);
                    if req.contains("POST /pair-setup") && !req.contains("/pair-pin-start") {
                        saw_transient_bg.store(true, Ordering::Release);
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            });

            let mut t_dev = dev;
            t_dev.port = t_port;
            let t_err = drive_cli_pair_only(
                &t_dev,
                AirPlay2Auth::TransientPin3939,
                Duration::from_millis(120),
                || async { Ok("3939".to_string()) },
            )
            .await
            .expect_err("stalled transient pair_only must time out cleanly");

            assert!(saw_transient_m1.load(Ordering::Acquire));
            assert!(t_err.to_ascii_lowercase().contains("timed out"));
            assert!(!t_err.to_ascii_lowercase().contains("airplay"));
            t_server.abort();
        });
    }

    #[test]
    fn test_cli_version_flags() {
        assert_eq!(
            parse_cli_args(&["--version".to_string()]).expect("parse --version"),
            CliCommand::Version
        );
        assert_eq!(
            parse_cli_args(&["-V".to_string()]).expect("parse -V"),
            CliCommand::Version
        );
        let line = cli_version_line();
        assert_eq!(
            line,
            format!("ThrowBeam CLI v{}", env!("CARGO_PKG_VERSION"))
        );
        assert!(!line.to_ascii_lowercase().contains("airplay"));
    }

    #[test]
    fn test_cli_discover_and_target_selection_with_audio_only_speakers() {
        let speaker = DiscoveredDevice::from_txt(
            "Kitchen Speaker",
            Some("Kitchen-Speaker.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 70)),
            7000,
            &[
                "deviceid=CC:DD:EE:FF:00:11".to_string(),
                // Audio + ALAC + CoreUtils + PTP, NO SCREEN_MIRRORING bit 7
                "features=0x40200,0x240".to_string(),
                "model=AudioAccessory5,1".to_string(),
            ],
        );
        let tv = DiscoveredDevice::from_txt(
            "Living Room",
            Some("Living-Room.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
            7000,
            &[
                "deviceid=AA:BB:CC:DD:EE:01".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        let macbook = DiscoveredDevice::from_txt(
            "Office Mac",
            Some("Office-Mac.local."),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 62)),
            7000,
            &[
                "deviceid=00:11:22:33:44:55".to_string(),
                "features=0x4A7FDFD5,0x38176FDE".to_string(),
                "model=Mac14,2".to_string(),
            ],
        );

        assert!(speaker.is_audio_only());
        assert_eq!(speaker.receiver_kind(), ReceiverKind::AudioOnly);

        // Discovery retains both Display+Audio TV and AudioOnly speaker while excluding macOS
        let retained =
            filter_cli_discovered_devices(vec![macbook.clone(), speaker.clone(), tv.clone()], None);
        assert_eq!(retained.len(), 2);

        // Text table labels audio-only speaker clearly without trademarked branding
        let table = format_discovered_devices_table(&retained);
        assert!(table.contains("[Audio Only]"));
        assert!(table.contains("Display + Audio"));
        assert!(!table.to_ascii_lowercase().contains("airplay"));

        // JSON preserves existing fields and adds receiver_kind + audio_only
        let json_str = format_discovered_devices_json(&retained).expect("format discover json");
        assert!(!json_str.to_ascii_lowercase().contains("airplay"));
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("parse json");
        let arr = parsed.as_array().expect("json array");
        let spk_json = arr
            .iter()
            .find(|v| v["id"] == "CC:DD:EE:FF:00:11")
            .expect("speaker in json");
        assert_eq!(spk_json["receiver_kind"], "AudioOnly");
        assert_eq!(spk_json["audio_only"], true);
        let tv_json = arr
            .iter()
            .find(|v| v["id"] == "AA:BB:CC:DD:EE:01")
            .expect("tv in json");
        assert_eq!(tv_json["receiver_kind"], "DisplayAndAudio");
        assert_eq!(tv_json["audio_only"], false);

        // Target selection prefers speaker when audio_only=true, TV when audio_only=false,
        // and falls back to speaker when only a speaker is present on the LAN
        let picked_audio = select_auto_discovered_target_for_mode(
            vec![tv.clone(), speaker.clone(), macbook.clone()],
            true,
        )
        .expect("audio_only selects speaker");
        assert_eq!(picked_audio.id, "CC:DD:EE:FF:00:11");

        let picked_video = select_auto_discovered_target_for_mode(
            vec![speaker.clone(), tv.clone(), macbook.clone()],
            false,
        )
        .expect("video mode prefers display");
        assert_eq!(picked_video.id, "AA:BB:CC:DD:EE:01");

        let picked_speaker_only =
            select_auto_discovered_target_for_mode(vec![macbook, speaker], false)
                .expect("speaker-only LAN still resolves cleanly");
        assert_eq!(picked_speaker_only.id, "CC:DD:EE:FF:00:11");
    }

    #[test]
    fn test_cli_handshake_audio_only_omits_video_channel_and_reports_timing() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");

        rt.block_on(async {
            let demo = DemoLoopbackReceiver::start()
                .await
                .expect("start demo receiver");
            let dev = demo.discovered_device();

            let mut connected = connect_and_drive_cli_handshake(
                &dev,
                AirPlay2Auth::PairedCredential(demo.paired_credential()),
                false,
                SessionStreamMode::AudioOnly,
                TimingProtocolPreference::NtpWithPtpFallback,
                0,
                0,
                false,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                || async { Ok("0000".to_string()) },
                |_| {},
            )
            .await
            .expect("AudioOnly handshake succeeds against demo sink");

            assert!(connected.client.protocol().is_audio_only());
            assert_eq!(connected.video_data_port, 0);
            assert_ne!(connected.audio_data_port, 0);
            let timing_str = format_cli_timing_status(connected.client.protocol());
            assert!(
                timing_str.contains("NTP") || timing_str.contains("PTP"),
                "expected NTP/PTP timing label, got '{timing_str}'"
            );
            assert!(!timing_str.to_ascii_lowercase().contains("airplay"));

            best_effort_teardown(&mut connected.client, Duration::from_secs(1)).await;
            demo.shutdown().await;
        });
    }

    #[test]
    fn test_engine_telemetry_snapshot_v01_json_backwards_compat() {
        let legacy_json = r#"{
            "capture_frames_received": 10,
            "encoded_frames": 9,
            "static_keepalive_frames": 1,
            "ring_overruns": 0,
            "last_encode_latency_us": 1200,
            "avg_encode_latency_us": 1150,
            "video_frames_sent": 9,
            "video_bytes_sent": 450000,
            "audio_packets_sent": 100,
            "audio_nacks_received": 0,
            "audio_retransmits_sent": 0,
            "feedback_heartbeats_sent": 2,
            "canvas_width": 1920,
            "canvas_height": 1080,
            "wifi_signal_dbm": -50,
            "wifi_link_quality": 60,
            "capture_is_dmabuf": true,
            "audio_active_links": 2,
            "audio_peak_level_permille": 420
        }"#;
        let decoded: throwbeam_linux::EngineTelemetrySnapshot =
            serde_json::from_str(legacy_json).expect("deserialize v0.1.x telemetry JSON");
        assert_eq!(decoded.canvas_width, 1920);
        assert_eq!(decoded.current_bitrate_bps, 0);
        assert_eq!(decoded.target_bitrate_bps, 0);
        assert_eq!(decoded.abr_congestion_level, 0);
        assert_eq!(decoded.abr_adjustments_count, 0);
        assert!(!decoded.audio_only_mode);
    }

    #[test]
    fn test_cli_audio_only_capture_config_uses_virtual_sink_and_firewall_hint() {
        let default_cfg = build_cli_audio_only_capture_config(
            None,
            parse_audio_app_selector(None),
            Some("ThrowBeam (Living Room)".to_string()),
            44_100,
        );
        assert!(default_cfg.uses_virtual_sink());
        assert!(default_cfg.manage_default_sink);
        assert_eq!(default_cfg.sample_rate, 44_100);
        assert!(!default_cfg.silence_pacing.enabled);
        assert_eq!(
            default_cfg.source,
            throwbeam_linux::AudioCaptureSource::VirtualSink {
                description: Some("ThrowBeam (Living Room)".to_string()),
            }
        );

        let app_cfg = build_cli_audio_only_capture_config(
            Some("spotify"),
            parse_audio_app_selector(Some("spotify")),
            Some("ThrowBeam (Living Room)".to_string()),
            48_000,
        );
        assert!(!app_cfg.uses_virtual_sink());
        assert!(!app_cfg.manage_default_sink);
        assert_eq!(app_cfg.sample_rate, 48_000);

        let plain = format_cli_handshake_error("Session handshake failed: timeout".into(), false);
        assert_eq!(plain, "Session handshake failed: timeout");
        let hinted = format_cli_handshake_error("Session handshake failed: timeout".into(), true);
        assert!(hinted.contains("UFW") && hinted.contains("inbound LAN UDP"));
    }

    #[test]
    fn test_cli_v03_flags_unpair_and_help_parsing() {
        let discover_non_lan = parse_cli_args(&[
            "discover".to_string(),
            "--direct-ip".to_string(),
            "203.0.113.10:7000".to_string(),
            "--allow-non-lan".to_string(),
        ])
        .expect("parse discover --allow-non-lan");
        assert!(matches!(
            discover_non_lan,
            CliCommand::Discover {
                allow_non_lan: true,
                direct_ip: Some(ref ip),
                ..
            } if ip == "203.0.113.10:7000"
        ));

        let pair_non_lan = parse_cli_args(&[
            "pair".to_string(),
            "--target".to_string(),
            "203.0.113.10:7000".to_string(),
            "--allow-non-lan".to_string(),
        ])
        .expect("parse pair --allow-non-lan");
        assert!(matches!(
            pair_non_lan,
            CliCommand::Pair {
                allow_non_lan: true,
                ..
            }
        ));

        let tp_sec = parse_cli_args(&[
            "test-pattern".to_string(),
            "--target".to_string(),
            "192.168.1.50:7000".to_string(),
            "--require-paired".to_string(),
            "--allow-non-lan".to_string(),
        ])
        .expect("parse test-pattern security flags");
        assert!(matches!(
            tp_sec,
            CliCommand::TestPattern {
                require_paired: true,
                allow_non_lan: true,
                transient: false,
                ..
            }
        ));

        let tp_conflict = parse_cli_args(&[
            "test-pattern".to_string(),
            "--require-paired".to_string(),
            "--transient".to_string(),
        ])
        .expect_err("reject test-pattern --require-paired + --transient");
        assert!(tp_conflict.contains("--require-paired"));

        let cast_v03 = parse_cli_args(&[
            "cast".to_string(),
            "--encoder".to_string(),
            "nvenc".to_string(),
            "--require-paired".to_string(),
            "--allow-non-lan".to_string(),
            "--no-metadata".to_string(),
            "--allow-cast-while-locked".to_string(),
        ])
        .expect("parse cast v0.3.0 flags");
        assert!(matches!(
            cast_v03,
            CliCommand::Cast {
                encoder: EncoderPreference::Nvenc,
                require_paired: true,
                allow_non_lan: true,
                no_metadata: true,
                allow_cast_while_locked: true,
                ..
            }
        ));

        let cast_conflict = parse_cli_args(&[
            "cast".to_string(),
            "--require-paired".to_string(),
            "--transient".to_string(),
        ])
        .expect_err("reject cast --require-paired + --transient");
        assert!(cast_conflict.contains("--require-paired"));

        let unpair_pos = parse_cli_args(&[
            "unpair".to_string(),
            "AA:BB:CC:DD:EE:01".to_string(),
            "--cred-file".to_string(),
            "/tmp/vault.json".to_string(),
        ])
        .expect("parse unpair positional");
        assert_eq!(
            unpair_pos,
            CliCommand::Unpair {
                target: "AA:BB:CC:DD:EE:01".to_string(),
                cred_file: Some("/tmp/vault.json".to_string()),
            }
        );

        let unpair_flag = parse_cli_args(&[
            "unpair".to_string(),
            "--target".to_string(),
            "192.168.1.50".to_string(),
        ])
        .expect("parse unpair --target");
        assert_eq!(
            unpair_flag,
            CliCommand::Unpair {
                target: "192.168.1.50".to_string(),
                cred_file: None,
            }
        );

        let unpair_missing =
            parse_cli_args(&["unpair".to_string()]).expect_err("reject unpair without target");
        assert!(unpair_missing.contains("unpair requires"));

        let unpair_extra = parse_cli_args(&[
            "unpair".to_string(),
            "AA:BB:CC:DD:EE:01".to_string(),
            "extra".to_string(),
        ])
        .expect_err("reject unpair extra positional arg");
        assert!(unpair_extra.contains("unexpected extra argument"));

        let help = cli_help_text();
        for needle in [
            "unpair",
            "nvenc",
            "--require-paired",
            "--allow-non-lan",
            "--no-metadata",
            "--allow-cast-while-locked",
        ] {
            assert!(help.contains(needle), "help text missing '{needle}'");
        }
        assert!(!help.to_ascii_lowercase().contains("airplay"));
    }

    #[test]
    fn test_cli_unpair_round_trip_and_vault_permissions() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::AtomicU64;

        static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "throwbeam_cli_unpair_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let vault_path = dir.join("throwbeam").join("credentials.json");

        let make_cred = |id: &str, name: &str| DeviceCredential {
            device_id: id.to_string(),
            device_name: name.to_string(),
            client_uuid: "11111111-2222-4333-8444-555555555555".to_string(),
            client_ltsk_hex: "11".repeat(32),
            client_ltpk_hex: "22".repeat(32),
            device_ltpk_hex: "33".repeat(32),
            paired_at_unix: 1_700_000_000,
        };

        let mut vault = CredentialVault::default();
        vault.put(
            make_cred("AA:BB:CC:DD:EE:01", "Living Room TV"),
            Some("192.168.1.50:7000"),
        );
        vault.put(
            make_cred("11:22:33:44:55:66", "Bedroom TV"),
            Some("[fe80::1]:7000"),
        );
        vault.put(
            make_cred("66:55:44:33:22:11", "Office Display"),
            Some("10.0.0.42:7000"),
        );
        vault.save(&vault_path).expect("save initial vault");

        // 1. Unpair by bare IPv4 removes canonical MAC + ip:port alias while preserving other devices
        let removed_ipv4 =
            run_unpair_at_path("192.168.1.50", &vault_path).expect("unpair by bare IPv4");
        assert_eq!(removed_ipv4.len(), 1);
        assert_eq!(removed_ipv4[0].0, "AA:BB:CC:DD:EE:01");

        let reloaded = CredentialVault::load(&vault_path).expect("reload vault after IPv4 unpair");
        assert!(reloaded.get("AA:BB:CC:DD:EE:01").is_none());
        assert!(reloaded.get("192.168.1.50:7000").is_none());
        assert!(reloaded.get("11:22:33:44:55:66").is_some());
        assert!(reloaded.get("66:55:44:33:22:11").is_some());

        let mode = std::fs::symlink_metadata(&vault_path)
            .expect("stat saved vault")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "saved vault must remain strict 0600");

        // 2. Unpair by bare IPv6 removes canonical MAC + bracketed IPv6 alias
        let removed_ipv6 = run_unpair_at_path("fe80::1", &vault_path).expect("unpair by bare IPv6");
        assert_eq!(removed_ipv6.len(), 1);
        assert_eq!(removed_ipv6[0].0, "11:22:33:44:55:66");

        let reloaded2 = CredentialVault::load(&vault_path).expect("reload vault after IPv6 unpair");
        assert!(reloaded2.get("11:22:33:44:55:66").is_none());
        assert!(reloaded2.get("[fe80::1]:7000").is_none());
        assert!(reloaded2.get("66:55:44:33:22:11").is_some());

        // 3. Unpair by compact lowercase MAC without colons removes remaining device
        let removed_mac =
            run_unpair_at_path("665544332211", &vault_path).expect("unpair by compact MAC");
        assert_eq!(removed_mac.len(), 1);
        assert_eq!(removed_mac[0].0, "66:55:44:33:22:11");

        let reloaded3 = CredentialVault::load(&vault_path).expect("reload empty vault");
        assert!(reloaded3.is_empty());

        // 4. Unpairing a non-existent device returns empty list cleanly
        let not_found =
            run_unpair_at_path("99:88:77:66:55:44", &vault_path).expect("unpair missing target");
        assert!(not_found.is_empty());

        // 5. Explicit --cred-file validation rejects empty path
        assert!(resolve_cli_vault_path(Some("   ")).is_err());
        assert_eq!(
            resolve_cli_vault_path(Some("/tmp/custom-vault.json")).expect("resolve explicit"),
            PathBuf::from("/tmp/custom-vault.json")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cli_allow_non_lan_policy_enforcement() {
        // Safe LAN, loopback, and non-metadata link-local addresses pass with allow_non_lan = false
        assert!(validate_cli_direct_ip_literal("192.168.1.50:7000", false).is_ok());
        assert!(validate_cli_direct_ip_literal("10.0.0.15", false).is_ok());
        assert!(validate_cli_direct_ip_literal("127.0.0.1:7000", false).is_ok());
        assert!(validate_cli_direct_ip_literal("[::1]:7000", false).is_ok());
        assert!(validate_cli_direct_ip_literal("169.254.10.20:7000", false).is_ok());

        // Public non-LAN IPv4 & IPv6 blocked by default with clear --allow-non-lan guidance
        let pub_v4_err = validate_cli_direct_ip_literal("8.8.8.8:7000", false)
            .expect_err("block public IPv4 by default");
        assert!(pub_v4_err.contains("--allow-non-lan"));
        assert!(!pub_v4_err.to_ascii_lowercase().contains("airplay"));
        assert!(validate_cli_direct_ip_literal("8.8.8.8:7000", true).is_ok());

        let pub_v6_err = validate_cli_direct_ip_literal("[2001:4860:4860::8888]:7000", false)
            .expect_err("block public IPv6 by default");
        assert!(pub_v6_err.contains("--allow-non-lan"));
        assert!(validate_cli_direct_ip_literal("[2001:4860:4860::8888]:7000", true).is_ok());

        // Cloud metadata endpoints are ALWAYS blocked even when --allow-non-lan is passed
        for metadata_target in [
            "169.254.169.254",
            "169.254.169.254:7000",
            "[::ffff:169.254.169.254]:7000",
            "fd00:ec2::254",
            "[fd00:ec2::254]:7000",
        ] {
            for allow in [false, true] {
                let err = validate_cli_direct_ip_literal(metadata_target, allow)
                    .expect_err("unconditionally block cloud metadata endpoint");
                assert!(
                    err.to_ascii_lowercase().contains("cloud metadata")
                        && err.to_ascii_lowercase().contains("unconditionally blocked"),
                    "unexpected error for {metadata_target} (allow={allow}): {err}"
                );
            }
        }

        // Unspecified / multicast / broadcast remain unconditionally blocked
        assert!(validate_cli_direct_ip_literal("0.0.0.0:7000", true).is_err());
        assert!(validate_cli_direct_ip_literal("224.0.0.251:5353", true).is_err());
        assert!(validate_cli_direct_ip_literal("255.255.255.255:7000", true).is_err());

        // Network errors when --allow-non-lan is set must NOT be misreported as policy refusals
        let net_err = format_direct_ip_policy_error(
            "8.8.8.8:7000",
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            true,
            &CoreError::Network("timed out connecting to direct-IP '8.8.8.8:7000'".to_string()),
        );
        assert!(net_err.contains("timed out"));
        assert!(!net_err.contains("Refusing Direct-IP target"));

        // Async discover rejects public & metadata targets immediately without touching network
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        rt.block_on(async {
            let err_pub =
                run_discover_async(Duration::from_millis(200), Some("8.8.8.8:7000"), false)
                    .await
                    .expect_err("async discover blocks public target without --allow-non-lan");
            assert!(err_pub.contains("--allow-non-lan"));

            let err_meta = run_discover_async(
                Duration::from_millis(200),
                Some("169.254.169.254:7000"),
                true,
            )
            .await
            .expect_err("async discover blocks cloud metadata even with --allow-non-lan");
            assert!(err_meta.to_ascii_lowercase().contains("cloud metadata"));
        });
    }

    #[test]
    fn test_cli_require_paired_auth_mode_and_identity_mismatch() {
        let open_dev = DiscoveredDevice::from_txt(
            "Open Speaker",
            Some("Open-Speaker.local."),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)),
            7000,
            &[
                "deviceid=AA:BB:CC:DD:EE:77".to_string(),
                "features=0x4A7FDFD5,0x3C177FDE".to_string(),
                "flags=0x0".to_string(),
                "model=AppleTV11,1".to_string(),
            ],
        );
        assert!(!open_dev.requires_pairing());

        // Default policy allows transient PIN 3939 when receiver doesn't require PIN
        assert!(matches!(
            select_cli_auth_strategy(&open_dev, None, None, false, false).expect("default auth"),
            AirPlay2Auth::TransientPin3939
        ));
        // --require-paired forces verified interactive PIN pairing instead of transient PIN 3939
        assert!(matches!(
            select_cli_auth_strategy(&open_dev, None, None, false, true)
                .expect("require_paired auth"),
            AirPlay2Auth::InteractiveOnScreenPin
        ));
        // Combining --require-paired and --transient is rejected
        assert!(select_cli_auth_strategy(&open_dev, None, None, true, true).is_err());

        // Loopback handshake tests: AuthModeEstablished + require_paired + identity mismatch warning
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        rt.block_on(async {
            let demo = DemoLoopbackReceiver::start()
                .await
                .expect("start demo receiver");
            let dev = demo.discovered_device();

            // 1. Verified Ed25519 credential succeeds with require_paired = true and reports VerifiedEd25519
            let mut ok_conn = connect_and_drive_cli_handshake(
                &dev,
                AirPlay2Auth::PairedCredential(demo.paired_credential()),
                true,
                SessionStreamMode::AudioOnly,
                TimingProtocolPreference::NtpWithPtpFallback,
                0,
                0,
                false,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                || async { Ok("0000".to_string()) },
                |_| {},
            )
            .await
            .expect("verified Ed25519 handshake succeeds with require_paired=true");
            assert_eq!(ok_conn.auth_mode, Some(SessionAuthMode::VerifiedEd25519));
            assert_eq!(
                ok_conn.auth_mode.expect("auth mode").label(),
                "Verified (Ed25519)"
            );
            best_effort_teardown(&mut ok_conn.client, Duration::from_secs(1)).await;

            // 2. Transient PIN 3939 is hard-blocked when require_paired = true
            let blocked_err = connect_and_drive_cli_handshake(
                &dev,
                AirPlay2Auth::TransientPin3939,
                true,
                SessionStreamMode::AudioOnly,
                TimingProtocolPreference::NtpWithPtpFallback,
                0,
                0,
                false,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                || async { Ok("0000".to_string()) },
                |_| {},
            )
            .await
            .err()
            .expect("require_paired=true must block TransientPin3939");
            assert!(
                blocked_err.to_ascii_lowercase().contains("verified")
                    || blocked_err.to_ascii_lowercase().contains("transient")
                    || blocked_err.to_ascii_lowercase().contains("paired"),
                "unexpected require_paired block error: {blocked_err}"
            );

            // 3. Mismatched receiver Ed25519 key triggers explicit SECURITY WARNING and never falls back
            let mut tampered = demo.paired_credential();
            tampered.device_ltpk_hex = "ff".repeat(32);
            let mismatch_err = connect_and_drive_cli_handshake(
                &dev,
                AirPlay2Auth::PairedCredential(tampered),
                false,
                SessionStreamMode::AudioOnly,
                TimingProtocolPreference::NtpWithPtpFallback,
                0,
                0,
                false,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                || async { Ok("0000".to_string()) },
                |_| {},
            )
            .await
            .err()
            .expect("tampered receiver Ed25519 key must fail verification");
            assert!(
                mismatch_err.contains("SECURITY WARNING"),
                "expected SECURITY WARNING on identity mismatch, got: {mismatch_err}"
            );
            assert!(
                mismatch_err.contains("unpair") && mismatch_err.contains("3939"),
                "expected unpair guidance and explicit no-3939-fallback notice, got: {mismatch_err}"
            );
            assert!(!mismatch_err.to_ascii_lowercase().contains("airplay"));

            demo.shutdown().await;
        });
    }

    #[test]
    fn test_cli_mpris_now_playing_forwarding_loopback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");

        rt.block_on(async {
            let demo = DemoLoopbackReceiver::start()
                .await
                .expect("start demo receiver");
            let dev = demo.discovered_device();

            let mut connected = connect_and_drive_cli_handshake(
                &dev,
                AirPlay2Auth::PairedCredential(demo.paired_credential()),
                true,
                SessionStreamMode::AudioOnly,
                TimingProtocolPreference::NtpWithPtpFallback,
                0,
                0,
                false,
                tokio::time::Instant::now(),
                HandshakeTimeouts::DEFAULT,
                || async { Ok("0000".to_string()) },
                |_| {},
            )
            .await
            .expect("connect AudioOnly demo session");

            // Minimal valid PNG signature + IHDR/IEND payload for artwork forwarding check
            let sample_png = vec![
                0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
                b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
                0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE,
                0x42, 0x60, 0x82,
            ];
            let update = NowPlayingUpdate {
                title: "Midnight City".to_string(),
                artist: "M83".to_string(),
                album: "Hurry Up, We're Dreaming".to_string(),
                position_us: 45_000_000,
                length_us: 243_000_000,
                playing: true,
                artwork_png: Some(sample_png.clone()),
            };

            let shutdown = AtomicBool::new(false);
            let mut np_state = CliNowPlayingState::default();
            forward_now_playing_update(
                &mut connected.client,
                &mut np_state,
                &update,
                &shutdown,
                &|_, _| {},
            )
            .await;

            // Pump briefly so DemoLoopbackReceiver processes all three SET_PARAMETER requests
            for _ in 0..8 {
                let _ =
                    tokio::time::timeout(Duration::from_millis(50), connected.client.step()).await;
                if demo.latest_metadata().is_some()
                    && demo.latest_artwork().is_some()
                    && demo.latest_progress().is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }

            let rx_meta = demo.latest_metadata().expect("demo received DMAP metadata");
            assert_eq!(rx_meta.title, "Midnight City");
            assert_eq!(rx_meta.artist.as_deref(), Some("M83"));
            assert_eq!(rx_meta.album.as_deref(), Some("Hurry Up, We're Dreaming"));

            let (rx_mime, rx_art) = demo.latest_artwork().expect("demo received artwork");
            assert_eq!(rx_mime, MIME_IMAGE_PNG);
            assert_eq!(rx_art, sample_png);

            let rx_prog = demo.latest_progress().expect("demo received progress");
            assert!(rx_prog.end_rtp != rx_prog.start_rtp);

            best_effort_teardown(&mut connected.client, Duration::from_secs(1)).await;
            demo.shutdown().await;
        });
    }

    #[test]
    fn test_cli_doctor_output_includes_v03_fields_and_redacts_secrets() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime");
        let mut report = rt.block_on(collect_doctor_report());

        // Populate realistic v0.3.0 diagnostic fields to assert rendering & redaction deterministically
        report.nvenc = throwbeam_linux::NvencProbeInfo {
            available: true,
            driver_api_version: Some("12.2".to_string()),
            dynamic_bitrate_ready: true,
            detail: "NVIDIA NVENC API 12.2 available (experimental)".to_string(),
        };
        report.inhibit_portal = throwbeam_linux::InhibitPortalDiagnostics {
            available: true,
            portal_version: Some(3),
            monitor_supported: true,
            detail: "org.freedesktop.portal.Inhibit v3 ready".to_string(),
        };
        report.mpris = throwbeam_linux::MprisDiagnostics {
            dbus_accessible: true,
            active_player_count: 1,
            playing_player_count: 1,
            artwork_policy: "local file:// only; <= 2 MiB raw; <= 512x512 stripped PNG".to_string(),
            detail: "1 player active (counts only; no track titles)".to_string(),
        };
        report.security_posture = throwbeam_linux::SecurityPostureDiagnostics {
            process_hardening: throwbeam_linux::ProcessHardeningReport {
                dumpable_disabled: false,
                core_dumps_disabled: true,
                skipped_by_env: false,
                prctl_error: None,
                rlimit_error: None,
            },
            credential_vault_present: true,
            credential_vault_mode: Some("0600".to_string()),
            credential_vault_mode_0600: true,
            credential_vault_is_symlink: false,
            settings_present: true,
            settings_mode: Some("0600".to_string()),
            settings_mode_0600: true,
            summary:
                "RLIMIT_CORE=0 (core dumps disabled, xdg-desktop-portal compatible); vault mode 0600; settings mode 0600"
                    .to_string(),
        };

        let text = format_doctor_report_output(&report, false).expect("format doctor text");
        assert!(text.contains("NVENC (experimental)"));
        assert!(text.contains("API 12.2"));
        assert!(text.contains("Inhibit Portal"));
        assert!(text.contains("MPRIS2 Watcher"));
        assert!(text.contains(
            "Core Dumps Disabled   : true (RLIMIT_CORE=0, env_override=false, xdg-desktop-portal compatible)"
        ));
        assert!(!text.contains("Dumpable Disabled"));
        assert!(text.contains("Credential Vault Mode"));
        assert!(text.contains("Settings File Mode"));
        assert!(text.contains("Security Posture Note"));

        let json_str = format_doctor_report_output(&report, true).expect("format doctor json");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("parse doctor json");
        assert_eq!(parsed["nvenc"]["available"], true);
        assert_eq!(parsed["nvenc"]["driver_api_version"], "12.2");
        assert_eq!(parsed["inhibit_portal"]["available"], true);
        assert_eq!(parsed["inhibit_portal"]["monitor_supported"], true);
        assert_eq!(parsed["mpris"]["active_player_count"], 1);
        assert_eq!(
            parsed["security_posture"]["process_hardening"]["core_dumps_disabled"],
            true
        );
        assert_eq!(
            parsed["security_posture"]["process_hardening"]["dumpable_disabled"],
            false
        );
        assert_eq!(
            parsed["security_posture"]["credential_vault_mode_0600"],
            true
        );

        // Verify sensitive track title / file:// URI injected into detail is scrubbed by bundle text
        let mut leaky = report;
        leaky.mpris.detail =
            "xesam:title=SuperSecretUnreleasedTrack mpris:artUrl=file:///home/alice/cover.png"
                .to_string();
        let redacted = format_doctor_report_output(&leaky, false).expect("format redacted text");
        assert!(!redacted.contains("SuperSecretUnreleasedTrack"));
        assert!(!redacted.contains("file:///home/alice/cover.png"));
    }
}
