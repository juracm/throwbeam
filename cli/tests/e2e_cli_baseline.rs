// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use throwbeam_core::{encode_bplist, BplistValue};

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_throwbeam-cli")
}

#[test]
fn test_cli_help_and_subcommand_overview() {
    let output = Command::new(cli_bin())
        .arg("--help")
        .output()
        .expect("spawn throwbeam-cli --help");
    assert!(output.status.success(), "expected exit 0 for --help");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ThrowBeam CLI"));
    assert!(!stdout.to_ascii_lowercase().contains("airplay"));
    assert!(stdout.contains("throwbeam-cli"));
    assert!(stdout.contains("discover"));
    assert!(stdout.contains("pair"));
    assert!(stdout.contains("test-pattern"));
    assert!(stdout.contains("cast"));
    assert!(stdout.contains("--audio-app"));
    assert!(stdout.contains("--monitor"));
    assert!(stdout.contains("--window"));
    assert!(stdout.contains("--direct-ip"));
    assert!(stdout.contains("--features"));
    assert!(stdout.contains("--width"));
    assert!(stdout.contains("--height"));
    assert!(stdout.contains("--fps"));
    assert!(stdout.contains("--duration-secs"));
    assert!(stdout.contains("--audio <tone|none>"));
    assert!(stdout.contains("'nvenc'"));

    // Running with zero arguments also prints help and exits 0
    let empty_out = Command::new(cli_bin())
        .output()
        .expect("spawn throwbeam-cli without args");
    assert!(empty_out.status.success());
    let empty_stdout = String::from_utf8_lossy(&empty_out.stdout);
    assert!(empty_stdout.contains("USAGE:"));
}

#[test]
fn test_cli_discover_features_bitmask_text_and_json() {
    // Text output mode
    let text_out = Command::new(cli_bin())
        .args(["discover", "--features", "0x4A7FDFD5,0x3C177FDE"])
        .output()
        .expect("run discover --features text");
    assert!(text_out.status.success());
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(text_stdout.contains("0x3C177FDE4A7FDFD5"));
    assert!(text_stdout.contains("Screen Mirroring (Bit 7):      true"));
    assert!(text_stdout.contains("Realtime Audio (Bit 9):        true"));
    assert!(text_stdout.contains("RFC 2198 RED Audio (Bit 11):   true"));
    assert!(text_stdout.contains("ALAC Lossless Audio (Bit 18):  true"));
    assert!(text_stdout.contains("CoreUtils HAP SRP-6a (Bit 38): true"));
    assert!(text_stdout.contains("IEEE 1588 PTP Timing (Bit 41): true"));

    // JSON output mode
    let json_out = Command::new(cli_bin())
        .args(["discover", "--features", "0x4A7FDFD5,0x3C177FDE", "--json"])
        .output()
        .expect("run discover --features --json");
    assert!(json_out.status.success());
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("valid feature JSON");
    assert_eq!(parsed["features_hex"], "0x3C177FDE4A7FDFD5");
    assert_eq!(parsed["screen_mirroring_bit7"], true);
    assert_eq!(parsed["audio_bit9"], true);
    assert_eq!(parsed["redundant_audio_bit11"], true);
    assert_eq!(parsed["alac_bit18"], true);
    assert_eq!(parsed["aac_eld_bit19"], true);
    assert_eq!(parsed["coreutils_srp6a_bit38"], true);
    assert_eq!(parsed["ptp_clock_bit41"], true);
    assert_eq!(parsed["screen_multi_hevc_bit42"], true);

    // Invalid feature string returns exit code 1
    let bad_out = Command::new(cli_bin())
        .args(["discover", "--features", "not-a-hex-mask"])
        .output()
        .expect("run discover --features invalid");
    assert_eq!(bad_out.status.code(), Some(1));
}

#[test]
fn test_cli_discover_direct_ip_travel_mode_bplist() {
    let mut root_map = BTreeMap::new();
    root_map.insert(
        "deviceID".to_string(),
        BplistValue::String("AA:BB:CC:DD:EE:01".to_string()),
    );
    root_map.insert(
        "name".to_string(),
        BplistValue::String("Studio Apple TV 4K".to_string()),
    );
    root_map.insert(
        "model".to_string(),
        BplistValue::String("AppleTV11,1".to_string()),
    );
    root_map.insert(
        "features".to_string(),
        BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
    );
    root_map.insert("statusFlags".to_string(), BplistValue::UInt(0x100644));
    root_map.insert(
        "sourceVersion".to_string(),
        BplistValue::String("1005.13.2".to_string()),
    );
    root_map.insert("pk".to_string(), BplistValue::Data(vec![0x42u8; 32]));

    let mut display_dict = BTreeMap::new();
    display_dict.insert("width".to_string(), BplistValue::UInt(1920));
    display_dict.insert("height".to_string(), BplistValue::UInt(1080));
    display_dict.insert("refreshRate".to_string(), BplistValue::UInt(60));
    root_map.insert(
        "displays".to_string(),
        BplistValue::Array(vec![BplistValue::Dict(display_dict)]),
    );

    let bplist_bytes = encode_bplist(&BplistValue::Dict(root_map));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback listener");
    let addr = listener.local_addr().expect("listener local_addr");

    let server_thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept Direct-IP probe");
        let mut req_buf = [0u8; 1024];
        let n = stream.read(&mut req_buf).expect("read GET /info request");
        let req_text = String::from_utf8_lossy(&req_buf[..n]);
        assert!(req_text.starts_with("GET /info RTSP/1.0"));

        let hdr = format!(
            "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            bplist_bytes.len()
        );
        stream
            .write_all(hdr.as_bytes())
            .expect("write GET /info response headers");
        stream
            .write_all(&bplist_bytes)
            .expect("write GET /info bplist body");
    });

    let output = Command::new(cli_bin())
        .args([
            "discover",
            "--timeout-ms",
            "50",
            "--direct-ip",
            &addr.to_string(),
            "--json",
        ])
        .output()
        .expect("run throwbeam-cli discover --direct-ip");

    server_thread.join().expect("join mock GET /info server");
    assert!(
        output.status.success(),
        "discover --direct-ip failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let devices: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse discovered devices JSON");
    let arr = devices.as_array().expect("JSON array of devices");
    let matching = arr
        .iter()
        .find(|d| d["id"] == "AA:BB:CC:DD:EE:01")
        .expect("Direct-IP probed Apple TV present in output");
    assert_eq!(matching["name"], "Studio Apple TV 4K");
    assert_eq!(matching["model"], "AppleTV11,1");
    assert_eq!(matching["discovery_source"], "DirectIpGetInfo");
}

#[test]
fn test_cli_argument_validation_and_error_exit_codes() {
    // Unknown subcommand -> exit code 2
    let unknown_sub = Command::new(cli_bin())
        .arg("nonexistent-subcommand")
        .output()
        .expect("run unknown subcommand");
    assert_eq!(unknown_sub.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&unknown_sub.stderr).contains("unknown subcommand"),
        "expected unknown subcommand error on stderr"
    );

    // Invalid --audio value for test-pattern -> exit code 2
    let bad_audio = Command::new(cli_bin())
        .args(["test-pattern", "--audio", "invalid-mode"])
        .output()
        .expect("run test-pattern with invalid --audio");
    assert_eq!(bad_audio.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_audio.stderr).contains("invalid --audio"),
        "expected invalid --audio error on stderr"
    );

    // Missing value for --width -> exit code 2
    let missing_width = Command::new(cli_bin())
        .args(["test-pattern", "--width"])
        .output()
        .expect("run test-pattern with missing --width value");
    assert_eq!(missing_width.status.code(), Some(2));
}

#[test]
fn test_cli_test_pattern_demo_sink_smoke() {
    let output = Command::new(cli_bin())
        .args([
            "test-pattern",
            "--demo-sink",
            "--duration-secs",
            "1",
            "--fps",
            "10",
        ])
        .output()
        .expect("run throwbeam-cli test-pattern --demo-sink");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "test-pattern --demo-sink failed (status={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("Session ACTIVE (sans-I/O Tokio)!"),
        "expected async sans-I/O active session log:\n{stdout}"
    );
    assert!(
        stdout.contains("Loopback Demo Sink verified:"),
        "expected loopback demo sink verification summary:\n{stdout}"
    );
    assert!(
        stdout.contains("rx_teardowns=2"),
        "expected clean Dual TEARDOWN verified by demo sink:\n{stdout}"
    );
    assert!(
        stdout.contains("Clean shutdown complete! Summary:"),
        "expected final test-pattern summary:\n{stdout}"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains("airplay"),
        "stdout must not expose 'AirPlay' branding:\n{stdout}"
    );
    assert!(
        !stderr.to_ascii_lowercase().contains("airplay"),
        "stderr must not expose 'AirPlay' branding:\n{stderr}"
    );
}
