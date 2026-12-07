// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

//! Standalone `throwbeam-core` example demonstrating the strict `sans-I/O` `AirPlay2Session`
//! driven by `TokioAirPlay2Client`.
//!
//! Run without any external TV hardware via the in-process `DemoLoopbackReceiver`:
//! ```bash
//! cargo run -p throwbeam-core --features runtime-tokio --example cast_test_pattern -- --demo-sink --duration-secs 3
//! ```
//!
//! Or stream animated SMPTE color bars + 48 kHz / 44.1 kHz ALAC audio to a real AirPlay 2 receiver:
//! ```bash
//! cargo run -p throwbeam-core --features runtime-tokio --example cast_test_pattern -- --target 192.0.2.50:7000 --duration-secs 10
//! ```

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use throwbeam_core::{
    build_synthetic_h264_test_frame, probe_direct_ip_async, AirPlay2Auth, AirPlay2Session,
    AirPlay2SessionConfig, CredentialVault, DemoLoopbackReceiver, OsRng, SessionEvent,
    StereoTestToneGenerator, SyntheticPatternStyle, TokioAirPlay2Client,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut target: Option<String> = None;
    let mut demo_sink = false;
    let mut duration_secs = 5u64;
    let mut fps = 15u32;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" | "-t" => {
                i += 1;
                target = args.get(i).cloned();
            }
            "--demo-sink" => demo_sink = true,
            "--duration-secs" | "-d" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    duration_secs = v.max(1);
                }
            }
            "--fps" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u32>().ok()) {
                    fps = v.clamp(1, 60);
                }
            }
            "--help" | "-h" => {
                println!(
                    "Usage: cast_test_pattern [--demo-sink | --target <IP[:PORT]>] [--duration-secs N] [--fps N]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if !demo_sink && target.is_none() {
        demo_sink = true;
    }

    let demo_receiver = if demo_sink {
        match DemoLoopbackReceiver::start().await {
            Ok(rx) => {
                println!(
                    "[example] Started Loopback Demo Sink at {}",
                    rx.control_addr()
                );
                Some(rx)
            }
            Err(e) => {
                eprintln!("[example] Failed to start Loopback Demo Sink: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

    let (device, auth) = if let Some(ref demo) = demo_receiver {
        (
            demo.discovered_device(),
            AirPlay2Auth::PairedCredential(demo.paired_credential()),
        )
    } else if let Some(addr) = target.as_deref() {
        let dev = match probe_direct_ip_async(addr, Duration::from_secs(3)).await {
            Ok(d) => d,
            Err(e) => {
                eprintln!("[example] Direct-IP probe failed for '{addr}': {e}");
                return ExitCode::from(1);
            }
        };
        let vault_path: PathBuf = CredentialVault::default_path();
        let vault = CredentialVault::load(&vault_path).unwrap_or_default();
        let alias = format!("{}:{}", dev.ip, dev.port);
        let auth = if let Some(cred) = vault.get(&dev.id).or_else(|| vault.get(&alias)).cloned() {
            AirPlay2Auth::PairedCredential(cred)
        } else {
            AirPlay2Auth::TransientPin3939
        };
        (dev, auth)
    } else {
        return ExitCode::from(1);
    };

    let mut cfg = AirPlay2SessionConfig::new(device.clone(), auth);
    cfg.source_width = 320;
    cfg.source_height = 192;

    let session = AirPlay2Session::new(cfg);
    let mut client = TokioAirPlay2Client::with_rng(device.ip, session, OsRng);
    if let Err(e) = client.connect_control(device.port).await {
        eprintln!("[example] Connect failed: {e}");
        return ExitCode::from(1);
    }

    match client.drive_until_streaming_ready().await {
        Ok(SessionEvent::StreamingReady { video_cipher, .. }) => {
            println!(
                "[example] StreamingReady! cipher={} | timing={:?} | clockID=0x{:016X}",
                video_cipher.as_str(),
                client.protocol().timing_mode(),
                client.protocol().clock_id()
            );
        }
        Ok(other) => {
            eprintln!("[example] Unexpected handshake event: {other:?}");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("[example] Handshake failed: {e}");
            return ExitCode::from(1);
        }
    }

    let first_frame =
        build_synthetic_h264_test_frame(320, 192, 0, SyntheticPatternStyle::AnimatedColorBarsIPcm);
    let avcc_record = first_frame.avcc_record();
    let stream_start_ns = client.now_ns();

    let negotiated_sr = client.protocol().audio_sample_rate();
    let mut tone = StereoTestToneGenerator::with_sample_rate(negotiated_sr);
    let frame_period = Duration::from_nanos(1_000_000_000 / u64::from(fps));
    let audio_period = Duration::from_nanos(client.protocol().audio_frame_duration_ns());

    let start = tokio::time::Instant::now();
    let end = start + Duration::from_secs(duration_secs);
    let mut next_video = start;
    let mut next_audio = start;
    let mut frame_idx = 0u32;

    while tokio::time::Instant::now() < end && !client.protocol().is_closed() {
        let now_inst = tokio::time::Instant::now();
        if now_inst >= next_video {
            let f = build_synthetic_h264_test_frame(
                320,
                192,
                frame_idx,
                SyntheticPatternStyle::AnimatedColorBarsIPcm,
            );
            let au = f.avcc_idr_au();
            let pts_ns = stream_start_ns.saturating_add(
                u64::from(frame_idx).saturating_mul(frame_period.as_nanos() as u64),
            );
            let now_ns = client.now_ns();
            if let Err(e) =
                client
                    .protocol_mut()
                    .send_codec_data_for_pts(now_ns, pts_ns, &avcc_record)
            {
                eprintln!("[example] CodecData error: {e}");
                break;
            }
            if let Err(e) = client.send_video_frame(&au, true, pts_ns, 320, 192).await {
                eprintln!("[example] Video send error: {e}");
                break;
            }
            frame_idx = frame_idx.wrapping_add(1);
            next_video += frame_period;
        }
        if now_inst >= next_audio {
            let af = tone.next_frame();
            if let Err(e) = client.send_audio_frame(&af.payload, true).await {
                eprintln!("[example] Audio send error: {e}");
                break;
            }
            next_audio += audio_period;
        }

        let wake_at = next_video.min(next_audio).min(end);
        let _ = tokio::time::timeout_at(wake_at, client.step()).await;
    }

    println!("[example] Sending Dual TEARDOWN...");
    if client.request_teardown().await.is_ok() {
        let td_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !client.protocol().is_closed() && tokio::time::Instant::now() < td_deadline {
            match tokio::time::timeout_at(td_deadline, client.step()).await {
                Ok(Ok(evs)) if evs.iter().any(|e| matches!(e, SessionEvent::Torndown)) => break,
                Ok(Ok(_)) => {}
                _ => break,
            }
        }
    }

    let v_stats = client.protocol().video_stats();
    let a_stats = client.protocol().audio_stats();
    println!(
        "[example] Complete! video_frames={}, video_bytes={}, audio_packets={}",
        v_stats.frames_sent, v_stats.bytes_sent, a_stats.packets_sent
    );

    if let Some(demo) = demo_receiver {
        let s = demo.stats().snapshot();
        println!(
            "[example] Loopback Demo Sink verified: rx_v_frames={}, rx_a_pkts={}, rx_teardowns={}",
            s.video_frames_received, s.audio_packets_received, s.teardowns_received
        );
        demo.shutdown().await;
    }

    ExitCode::SUCCESS
}
