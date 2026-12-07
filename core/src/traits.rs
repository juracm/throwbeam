// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Platform-agnostic media frame descriptors, capture targets, and sink transport traits.

use serde::{Deserialize, Serialize};

use crate::discovery::DiscoveredDevice;
use crate::error::CoreError;

/// Supported wireless display sink wire protocols across ThrowBeam phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SinkProtocol {
    /// Phase 1: Apple AirPlay 2 (RTSP/1.0 + HAP SRP-6a/X25519 + streamType 110/96 + PTP 0xD7).
    AirPlay2,
    /// Phase 2: Google Cast v2 (TLS + Protobuf on TCP 8009 + 0F5096E8 AES-CTR UDP RTP).
    GoogleCast,
    /// Phase 4: Miracast over Infrastructure ([MS-MICE] TCP 7250 + WFD RTSP TCP 7236).
    MiracastMice,
    /// Phase 4: DLNA / DIAL UPnP AVTransport media casting.
    DlnaDial,
}

/// Pixel and bitstream formats carried across the zero-copy frame pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixelFormat {
    /// Planar Y + interleaved UV 4:2:0 (native VA-API / NVENC / MediaCodec input).
    Nv12,
    /// Planar YUV 4:2:0.
    I420,
    /// 32-bit BGRA desktop compositor surface.
    Bgra8888,
    /// 32-bit RGBA surface.
    Rgba8888,
    /// Encoded H.264 Annex-B elementary byte-stream (`00 00 00 01` start codes).
    H264AnnexB,
    /// Encoded H.264 AVCC access unit (4-byte Big-Endian NALU lengths).
    H264Avcc,
    /// Encoded HEVC / H.265 Annex-B elementary byte-stream.
    HevcAnnexB,
}

/// Zero-copy platform memory handle avoiding CPU-to-GPU roundtrips (<45ms glass-to-glass target).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZeroCopyBufferHandle {
    /// Linux DRM/PipeWire/VA-API `DMA-BUF` file descriptor with plane layout metadata.
    DmaBuf {
        fd: i32,
        stride: u32,
        offset: u32,
        drm_modifier: u64,
    },
    /// Pre-allocated ring-buffer memory slot index (zero hot-path heap allocation).
    RingSlot {
        slot_index: usize,
        byte_len: usize,
        stride: u32,
    },
}

/// Video frame descriptor traversing `FrameSource` -> `ZeroCopyRingBuffer` -> `CastSink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoFrame {
    pub sequence: u64,
    pub width: u32,
    pub height: u32,
    /// Monotonic presentation timestamp in nanoseconds (`CLOCK_MONOTONIC` / PTP anchored).
    pub pts_ns: u64,
    /// True if this frame is an instantaneous decoder refresh (IDR) keyframe.
    pub is_keyframe: bool,
    pub format: PixelFormat,
    pub handle: ZeroCopyBufferHandle,
    /// Optional inline payload for encoded NALUs / SPS+PPS or unit testing.
    pub inline_payload: Vec<u8>,
}

/// Screen capture target mode supporting ThrowBeam's Day-1 Linux differentiators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureTargetMode {
    /// Mirror a physical monitor by connector index or name.
    PrimaryMonitor { connector: Option<String> },
    /// Day-1 Differentiator: Single-Window capture with optional per-app PipeWire audio isolation.
    SingleWindow {
        window_id: u64,
        app_id: Option<String>,
        title_hint: Option<String>,
        isolate_app_audio: bool,
    },
    /// Day-1 Differentiator: Virtual Extended Display (Mutter RecordVirtual, KWin, Hyprland, Sway, XRandR).
    VirtualExtendedDisplay {
        name: String,
        width: u32,
        height: u32,
        refresh_hz: u32,
    },
}

/// Audio sample or compressed frame encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudioFormat {
    /// 16-bit signed Little-Endian stereo PCM (44,100 Hz, 352 samples = 1408 bytes for AirPlay 2).
    PcmS16Le,
    /// 32-bit float Little-Endian stereo PCM (native PipeWire graph format).
    PcmF32Le,
    /// Apple Lossless Audio Codec (ALAC 352-sample frame).
    Alac,
    /// Opus low-latency audio frame (Google Cast / WebRTC).
    Opus,
}

/// Per-application audio isolation mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudioIsolationTarget {
    /// Capture full desktop system audio mix (muting or preserving local speakers).
    SystemMix { mute_local_speakers: bool },
    /// Isolate a single application's audio stream by PipeWire node ID.
    PipeWireNode {
        node_id: u32,
        app_name: Option<String>,
    },
    /// Isolate a single application tree by process ID (`application.process.id`).
    ApplicationProcess {
        pid: u32,
        binary_name: Option<String>,
    },
}

/// Audio frame descriptor produced by `AudioSource` and consumed by `CastSink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioFrame {
    pub sequence: u64,
    pub sample_rate: u32,
    pub channels: u8,
    pub samples_per_channel: u32,
    pub pts_ns: u64,
    pub format: AudioFormat,
    pub payload: Vec<u8>,
}

/// Real-time sink transport statistics used by the adaptive bitrate/resolution loop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkTransportStats {
    pub video_frames_sent: u64,
    pub video_keyframes_sent: u64,
    pub video_bytes_sent: u64,
    pub audio_packets_sent: u64,
    pub audio_nacks_received: u64,
    pub audio_retransmits_sent: u64,
    pub avg_write_latency_us: u64,
    pub heartbeats_sent: u64,
}

/// Foundational synchronous trait implemented by legacy wireless receiver backends alongside the
/// sans-I/O [`crate::airplay2::AirPlay2Session`] protocol engine (`AirPlay2Sink`, Phase 2
/// `GoogleCastSink`, Phase 4 `MiracastMiceSink`, `DlnaDialSink`).
///
/// Designed for 1-to-N Multi-TV Fan-Out: a single encoded `VideoFrame` and `AudioFrame`
/// can be dispatched concurrently to multiple `CastSink` instances.
pub trait CastSink: Send {
    /// Returns the wire protocol implemented by this sink.
    fn protocol(&self) -> SinkProtocol;

    /// Returns the discovered receiver metadata (`deviceID`, `IP:Port`, 64-bit `features`, etc.).
    fn device_info(&self) -> &DiscoveredDevice;

    /// Establishes control signaling, pairing verification, and media transport sockets.
    fn connect(&mut self) -> Result<(), CoreError>;

    /// Transmits an encoded (or zero-copy hardware-backed) video frame to the receiver.
    fn send_video_frame(&mut self, frame: &VideoFrame) -> Result<(), CoreError>;

    /// Transmits an audio frame to the receiver and updates RTP/PTP timing anchors.
    fn send_audio_frame(&mut self, frame: &AudioFrame) -> Result<(), CoreError>;

    /// Executes the periodic RTSP `/feedback` & timing heartbeat tick.
    fn heartbeat_tick(&mut self) -> Result<(), CoreError>;

    /// Returns real-time transport and NACK telemetry.
    fn stats(&self) -> SinkTransportStats;

    /// Gracefully tears down all active stream channels and dismisses the receiver UI overlay.
    fn teardown(&mut self) -> Result<(), CoreError>;
}

/// Foundational trait for platform video capture producers (Linux PipeWire/X11,
/// Windows `Windows.Graphics.Capture`, macOS `ScreenCaptureKit`, Android `MediaProjection`).
pub trait FrameSource: Send {
    /// Returns the active capture target mode (`PrimaryMonitor`, `SingleWindow`, `VirtualExtendedDisplay`).
    fn target_mode(&self) -> &CaptureTargetMode;

    /// Starts screen/window/virtual-monitor capture.
    fn start(&mut self) -> Result<(), CoreError>;

    /// Polls the next available zero-copy video frame without blocking the hot streaming thread.
    fn poll_frame(&mut self) -> Result<Option<VideoFrame>, CoreError>;

    /// Requests an immediate IDR keyframe from the underlying hardware encoder (e.g., on NACK or sink join).
    fn request_keyframe(&mut self) -> Result<(), CoreError>;

    /// Cleanly stops capture and removes any virtual extended monitor.
    fn stop(&mut self) -> Result<(), CoreError>;
}

/// Foundational trait for platform audio capture producers supporting per-app audio isolation.
pub trait AudioSource: Send {
    /// Returns the active audio isolation target (`SystemMix`, `PipeWireNode`, `ApplicationProcess`).
    fn isolation_target(&self) -> &AudioIsolationTarget;

    /// Starts audio capture and graph routing.
    fn start(&mut self) -> Result<(), CoreError>;

    /// Polls the next available audio frame (e.g., 352 stereo samples at 44.1 kHz for AirPlay 2).
    fn poll_audio(&mut self) -> Result<Option<AudioFrame>, CoreError>;

    /// Stops audio capture and restores any isolated application audio routing.
    fn stop(&mut self) -> Result<(), CoreError>;
}
