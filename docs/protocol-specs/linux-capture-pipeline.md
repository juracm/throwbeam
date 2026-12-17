# Linux Capture, Hardware Encoding & Lock-Free `sans-I/O` A/V Pipeline Specification

**Status:** Hardware-Verified Architecture & Implementation Specification (`Ubuntu Wayland / Intel Gen Graphics` → `AppleTV11,1` `tvOS 27.2`)  
**License Guardrail:** `GPL-3.0-or-later` (`Copyright (c) 2026 juracm`); Strictly Permissive Third-Party Dependencies Only, Zero External GPL/LGPL or Patent-Encumbered Codec Bundling  
**Crates Covered:** `throwbeam-core` (`core/`), `throwbeam-linux` (`linux/`), `throwbeam-cli` (`cli/`), `throwbeam-gui` (`gui/`)  
**Driver Policy:** `throwbeam-linux`, `throwbeam-gui`, and all network-facing `throwbeam-cli` subcommands (`discover`, `pair`, `test-pattern`, `cast`) drive `AirPlay2Session` + `TokioAirPlay2Client` exclusively; legacy blocking `std::net` wrappers in `core/` are marked `#[deprecated]` and retained only for external backwards compatibility.  
**Latency Budget:** `< 45 ms` end-to-end glass-to-glass at `1080p60` (`16.67 ms` video quantum, `7.33 ms` @ `48 kHz` / `7.98 ms` @ `44.1 kHz` audio quantum)

---

## 1. End-to-End Pipeline Architecture

`throwbeam-linux` bridges Wayland/PipeWire desktop capture and runtime-loaded hardware H.264 encoding directly into `throwbeam-core`'s deterministic `sans-I/O` protocol engine (`AirPlay2Session` + `TokioAirPlay2Client`).

```text
+---------------------------------------------------------------------------------------------------+
|                                   throwbeam-linux (Capture & Encode)                              |
|                                                                                                   |
|  [Wayland Compositor] --(ashpd 0.14 zbus/tokio + per-mode token)--> [PipeWire Video (StreamRc)]   |
|                                                                           |                       |
|                                        Non-blocking DMA-BUF + BlitCompletionSignal async return   |
|                                                                           v                       |
|                                           [Runtime dlopen Encoder (renderD128 priority)]          |
|                                           1. libva-drm.so.2: VAEntrypointVideoProc (VPP scale +   |
|                                              letterbox -> even 1920x1080 NV12 VASurface)          |
|                                              + VAEntrypointEncSliceLP / VAEntrypointEncSlice      |
|                                              + Hardware BRC (CBR -> VBR -> CQP, HRD=bitrate/4)    |
|                                              + 10 Hz (100 ms) static-screen VASurface repeat      |
|                                              + <= 2.0 s wall-clock IDR cadence                    |
|                                           2. libopenh264.so.8 (Cisco BSD software fallback)       |
|                                           3. libx264.so.165/.164/.163 (optional runtime dlopen    |
|                                              software fallback; x264-dlopen default feature)      |
|                                           4. NVENC (no-op trait stub when libnvidia-encode absent)|
|                                                                           |                       |
|                                                    Encoded H.264 AVCC (PixelFormat::H264Avcc)     |
|                                                                           v                       |
|  [PipeWire Audio Stream] ----------------------------------------> [FramePoolRingBuffer<16>]      |
|  (Native 48000 Hz F32LE -> S16LE via ephemeral                     |  (64B cache-line SPSC,       |
|   throwbeam_virtual_sink; auto 44100 Hz fallback;                  |   2 MiB pre-allocated slots) |
|   AudioIsolationTarget: SystemMix / AppName / PID / Muted)         |                              |
|         |                                                          |                              |
|         | Exact 352-sample (1408 B) quantum accumulator            |                              |
|         v                                                          v                              |
|  [ZeroCopyRingBuffer<AudioFrame, 64>]                       [pop_with_slice(|desc, avcc| ...)]    |
+---------|----------------------------------------------------------|------------------------------+
          |                                                          |
          v                                                          v
+---------------------------------------------------------------------------------------------------+
|                        throwbeam-core (sans-I/O Core + TokioAirPlay2Client)                       |
|                                                                                                   |
|  ProtocolInput::EnqueueAudioFrame                   ProtocolInput::EnqueueVideoFrame              |
|         |                                                  |                                      |
|         v                                                  v                                      |
|   [AudioFramer]                                   [VideoChannelMachine]                           |
|   - 0 dB bit-exact default (opt-in --tv-boost)    - 120 ms cipher probe fallback                  |
|   - ALAC 48k/44.1k (1416B) or LPCM 48k (1408B)    - 128-byte streamType=110 header                |
|   - RFC 2198 RED (PT=97) + ChaCha20-Poly1305      - ChaCha20-Poly1305 / AES-128-CTR               |
|   - 512-slot RetransmitRingBuffer (0xD5/0xCD->0xD6)        |                                      |
|         |                                                  |                                      |
|         +--------------------+-----------------------------+                                      |
|                              |                                                                    |
|                              v                                                                    |
|                     [ClockSyncMachine] (Shared Arc<TimingClock>)                                  |
|                     - Primary: unprivileged NTP (TimingUdp 0xD2->0xD3 + 0xD4 20B TimeAnnounce)    |
|                     - Auto Fallback: PTP (0xD7 28B TimeAnnounce + staggered OPTIONS * probes)     |
|                              |                                                                    |
|                              v                                                                    |
|                    [TokioAirPlay2Client] (ControlTcp [2s /feedback bplist], EventTcp,             |
|                                           VideoTcp [IP_TOS=0x88],                                 |
|                                           AudioDataUdp / AudioControlUdp / TimingUdp [0xB8])      |
+---------------------------------------------------------------------------------------------------+
```

### 1.1 Strict Error Handling, License & Environment Invariants
- Every module in `throwbeam-core` and `throwbeam-linux` enforces `#![deny(clippy::unwrap_used)]` and `#![cfg_attr(not(test), deny(clippy::expect_used))]`.
- Library crates return typed `CoreError` (`thiserror`); `anyhow` is permitted **only** in binary crates (`throwbeam-cli`, `throwbeam-gui`).
- Zero external copyleft or patent-encumbered codecs (`x264`, `x265`, `fdk-aac`, GStreamer `gst-plugins-ugly`, `UxPlay`) are statically/dynamically linked at build time or bundled in ThrowBeam artifacts. Optional runtime `dlopen` of system or Flatpak `codecs-extra` `libx264` is gated behind the `x264-dlopen` default Cargo feature in `throwbeam-linux` (disable with `--no-default-features` for pure VA-API + Cisco OpenH264 non-GPL builds). All Rust third-party dependencies pass `cargo deny check advisories bans licenses sources` against `deny.toml` under permissive licenses only.
- When building or testing inside a Snap-confined terminal, developers source `scripts/dev-env.sh` to put `${HOME}/.cargo/bin` on `PATH`, auto-detect `LIBCLANG_PATH` (for `pipewire-sys`/`bindgen`) and multiarch `PKG_CONFIG_PATH`, and restore host `XDG_RUNTIME_DIR=/run/user/$(id -u)` + `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus` so `ashpd` and `pipewire` reach the host session bus and PipeWire daemon.

---

## 2. Wayland `xdg-desktop-portal` (`ashpd 0.14` on `zbus/tokio`) + PipeWire `DMA-BUF` Capture

`PipeWireVideoCapture` acquires compositor surfaces on Wayland (GNOME Mutter, KDE KWin, Hyprland, Sway) without root privileges or compositor-specific patches.

### 2.1 `org.freedesktop.portal.ScreenCast` Lifecycle & Per-Mode `restore_token` Persistence
- **Crate Configuration:** `throwbeam-linux` configures:
  ```toml
  ashpd = { version = "0.14", default-features = false, features = ["tokio", "wayland", "screencast"] }
  pipewire = "0.10" # MIT; required for modern libpipewire 1.6.x C headers
  ```
  Disabling default features aligns `ashpd` with `tokio`/`zbus` and eliminates duplicate async runtimes.
- **Session Flow (`open_screencast_session(mode, window_id: Option<ashpd::WindowIdentifier>, token_store)`):**
  1. **`CreateSession`:** Opens an `ashpd::desktop::screencast::Screencast` D-Bus proxy over the session bus. Accepts `window_id: Option<ashpd::WindowIdentifier>` (`None` in `throwbeam-cli`, Wayland parent surface handle in `throwbeam-gui`).
  2. **`SelectSources` & Per-Mode Token Policy (`PortalRestoreTokenStore::for_mode`):**
     - `CaptureTargetMode::PrimaryMonitor { .. }` $\rightarrow$ `SourceType::MONITOR`, `PersistMode::ExplicitlyRevoked`, persisted in `$XDG_STATE_HOME/throwbeam/portal_restore_token_monitor` (`0600`, with backwards-compatible read fallback to legacy `portal_restore_token`).
     - `CaptureTargetMode::VirtualExtendedDisplay { .. }` $\rightarrow$ `SourceType::VIRTUAL`, `PersistMode::ExplicitlyRevoked`, persisted in `$XDG_STATE_HOME/throwbeam/portal_restore_token_virtual` (`0600`).
     - `CaptureTargetMode::SingleWindow { .. }` $\rightarrow$ `SourceType::WINDOW`, **`PersistMode::DoNot`**. Window handles are ephemeral and users expect to pick which window to share each time, so `SingleWindow` never reuses or persists a `restore_token` (and unlinks any stale `portal_restore_token_window`).
     - When `XDG_STATE_HOME` is unset, tokens resolve `~/.local/state/throwbeam/` and then `$XDG_RUNTIME_DIR/throwbeam/` (never falling back to world-writable `/tmp`), written atomically with `0600` permissions.
  3. **`Start` & Revocation Recovery:** Passes `window_id.as_ref()` to `Start` and atomically persists any returned `restore_token` for `PrimaryMonitor` and `VirtualExtendedDisplay`. If a stored token has been revoked or fails to start, `throwbeam-linux` clears the stale token and retries once interactively.
  4. **`OpenPipeWireRemote`:** Obtains the PipeWire node ID (`pw_node_id: u32`) and authenticated PipeWire socket `OwnedFd`.

### 2.2 Non-Blocking PipeWire `StreamRc` `DMA-BUF` Capture, `chunk.size == 0` & Safe FD Lifetime
`PipeWireVideoCapture` connects to the remote fd on a dedicated PipeWire main-loop thread (`pw::stream::StreamRc`) and negotiates `SPA_MEDIA_TYPE_video` / `SPA_MEDIA_SUBTYPE_raw` with GNOME Mutter / KWin:
- **Two-Pod `SPA_PARAM_EnumFormat` Advertisement & Fixation:**
  1. **Pod 1 (Zero-Copy `DMA-BUF`):** Advertises `SPA_VIDEO_FORMAT_BGRx` / `SPA_VIDEO_FORMAT_BGRA` / `SPA_VIDEO_FORMAT_NV12` / `SPA_VIDEO_FORMAT_RGBA` / `SPA_VIDEO_FORMAT_RGBx` with `SPA_FORMAT_VIDEO_modifier` carrying `SPA_POD_PROP_FLAG_MANDATORY | SPA_POD_PROP_FLAG_DONT_FIXATE` enumerating `/dev/dri/renderD128`-supported DRM format modifiers (Intel Tile4/Y/X/CCS + `DRM_FORMAT_MOD_LINEAR`).
  2. **Pod 2 (Modifier-less `MemFd` Fallback):** Advertises the same pixel formats *without* `SPA_FORMAT_VIDEO_modifier` for software encoders (`libopenh264.so`, runtime-loaded `libx264`) or compositors unable to export DMA-BUF.
  3. **Fixation in `param_changed`:** When PipeWire invokes `param_changed(SPA_PARAM_Format)` with a modifier still marked `DONT_FIXATE`, `pw_video.rs` selects a valid render-node modifier (falling back to linear if needed) and re-calls `stream.update_params` with the fixated modifier pod alongside `SPA_PARAM_Buffers` (`1 << SPA_DATA_DmaBuf` when fixated with modifier; `1 << SPA_DATA_MemFd | 1 << SPA_DATA_MemPtr` otherwise). Without this two-pod fixation handshake, GNOME Mutter silently degrades to SHM.
- **`chunk.size == 0` Handling:** Wayland compositors legitimately leave `spa_chunk.size == 0` and `spa_data.maxsize == 0` on `SPA_DATA_DmaBuf` planes. `pw_video.rs` accepts `chunk.size == 0` on `SPA_DATA_DmaBuf` as long as `(spa_chunk.flags & SPA_CHUNK_FLAG_CORRUPTED) == 0`, while enforcing `chunk.size > 0` on `MemFd`/`MemPtr` buffers.
- **Safe `DMA-BUF` FD Duplication & Non-Blocking Async Buffer Return (`StreamRc` + `pw::channel`):**
  - Never wrap `spa_data.fd` directly with `OwnedFd::from_raw_fd(spa_data.fd)` (dropping it would close PipeWire's internal pool FD). Always duplicate via `libc::fcntl(spa_data.fd, libc::F_DUPFD_CLOEXEC, 0)` into an `OwnedFd`.
  - To avoid blocking PipeWire's real-time `.process()` callback while still preventing Mutter from overwriting a DMA-BUF during GPU VPP blit, `pw_video.rs` tracks in-flight `pw_buffer` pointers in an `in_flight_buffers` map and attaches a `BlitCompletionSignal::with_on_done(...)` callback that posts the buffer address back onto a `pw::channel::Sender<usize>`. Once `VaApiEncoder` finishes `vaSyncSurface` (or if the signal is dropped), the PipeWire main loop asynchronously calls `stream.queue_buffer(...)` to return the buffer to the compositor with zero callback stalls.
- **Monotonic Timestamping:** Preserves `SPA_META_Header::pts` when present; otherwise stamps `CLOCK_MONOTONIC` anchored to `MonotonicClockBase`.

### 2.3 Lock-Free Ingestion into `FramePoolRingBuffer<16>` (`2 MiB` Slots)
To decouple the PipeWire callback thread from hardware encoding and Tokio network I/O without mutexes or per-frame heap allocations (`core/src/ringbuf.rs`):
- `FramePoolRingBuffer<16>` pre-allocates 16 contiguous `RingSlot` buffers of **`VIDEO_RING_SLOT_CAPACITY_BYTES = 2 * 1024 * 1024` (`2 MiB`)** each (`linux/src/pipeline.rs`), matching `VaApiEncoder`'s `1920x1088` coded buffer so complex high-contrast text IDRs never overflow a slot or trigger a keyframe dropout loop.
- Once the encoder worker finishes an H.264 access unit, it normalizes Annex-B $\rightarrow$ AVCC and publishes into `FramePoolRingBuffer::push_encoded_slice(...)` with zero heap allocations.
- If `FramePoolRingBuffer` returns `CoreError::RingBufferFull`, `overrun_count` increments atomically and the encoder immediately forces an IDR on the next accepted frame (`request_keyframe()`).

---

## 3. Dynamic Hardware H.264 Encoding via Runtime `dlopen`

To guarantee zero external GPL/LGPL or patent-encumbered codec bundling while achieving `< 8 ms` encode latency on Linux VA-API GPUs (`/dev/dri/renderD128`), `throwbeam-linux` defines a unified `H264VideoEncoder` trait and loads vendor libraries at runtime via `dlopen` (`RTLD_NOW | RTLD_LOCAL`).

### 3.1 Runtime Backend Priority

| Priority | Backend Variant | Runtime Shared Libraries (`dlopen`) | Status & Behavior |
| :--- | :--- | :--- | :--- |
| **1 (Primary)** | `VaApiHardware` | `libva.so.2` + `libva-drm.so.2` | **Full implementation.** Opens `/dev/dri/renderD128` (fallback `renderD129`), negotiates `VAProfileH264ConstrainedBaseline` / `VAProfileH264High` with `VAEntrypointEncSliceLP` (low-power Intel QuickSync/Xe) or `VAEntrypointEncSlice` (AMD/general VA-API), paired with `VAEntrypointVideoProc` (VPP) scaling/letterboxing. |
| **2 (Fallback)** | `CiscoOpenH264Fallback` | `libopenh264.so.8` (then `.so.7`, `.so`, ABI `>= 2.6`) | **Full BSD software fallback.** Used automatically when VA-API is absent or via `--encoder openh264`. Performs even-dimension letterbox + BGRA$\rightarrow$I420 conversion before calling `WelsCreateSVCEncoder`. |
| **3 (Optional Fallback)** | `X264Fallback` | `libx264.so.165`, `.164`, `.163`, or ABI-verified `libx264.so` (`X264_BUILD` 165/164/163) | **Optional runtime software fallback (`x264-dlopen` default feature; disable via `--no-default-features`).** Never linked or bundled; loads system or Flatpak `org.freedesktop.Platform.codecs-extra` `libx264` via `dlopen`, verifies `x264_encoder_open_<BUILD>`, performs CPU BT.709 letterboxing into I420 planes, and encodes zero-latency Constrained Baseline (`bframes=0`, `ref=1`, `repeat-headers=1`). Used automatically after VA-API and OpenH264, or explicitly via `--encoder x264`. |
| **4 (Stub)** | `NvencHardware` | `libnvidia-encode.so.1` | **No-op trait stub.** Preserves the `H264VideoEncoder` trait boundary and returns `CoreError::Unsupported` if explicitly requested on hosts without an NVENC implementation. |

### 3.2 VA-API Zero-Copy Import, VPP Even-Dimension Letterboxing & Hardware BRC
Wayland single-window capture frequently emits **odd-pixel dimensions** (e.g., `1137x843`) and resizes dynamically. Feeding odd dimensions directly into H.264 4:2:0 (`NV12`) hardware encoders causes driver errors or macroblock corruption, and changing encoder dimensions mid-drag forces costly SPS/PPS renegotiation on `tvOS`.

`VaApiEncoder` resolves both on the GPU render node (`/dev/dri/renderD128`):
1. **Fixed Even-Dimension Canvas (`target_w x target_h`):** Allocates a fixed macroblock-aligned `NV12` `VASurface` pool (`1920x1088` with `frame_crop_bottom_offset = 4` for `1080p` when `WifiLinkMetrics::recommended_initial_resolution() == "1080p"`, or `1280x720` on weak Wi-Fi; always even-aligned).
2. **DMA-BUF Import:** Imports each incoming PipeWire `VideoInputBuffer::DmaBuf` directly into a transient source `VASurfaceID` via `vaCreateSurfaces` with `VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2` (`VADRMPRIMESurfaceDescriptor`, carrying plane offsets, pitches, and DRM modifier).
3. **`VAEntrypointVideoProc` (VPP) Stage:** Runs a single GPU-resident `VAProcPipelineParameterBufferType` pass (`vaBeginPicture` $\rightarrow$ `vaRenderPicture` $\rightarrow$ `vaEndPicture` $\rightarrow$ `vaSyncSurface`) that converts `BGRx`/`BGRA`/`RGBA`/`NV12` to `NV12` (`VA_RT_FORMAT_YUV420`, BT.709) and aspect-ratio letterboxes arbitrary source dimensions (`output_background_color = 0xFF000000`) into the fixed encode surface, then triggers `BlitCompletionSignal::notify_done()` so PipeWire can recycle the compositor's DMA-BUF asynchronously.
4. **H.264 Encode Stage (`VAEntrypointEncSliceLP` / `VAEntrypointEncSlice`) & Hardware BRC:**
   - **Profile / Level:** H.264 Constrained Baseline (`profile_idc = 66`) or High (`profile_idc = 100`), Level `4.2` (`1080p60`), with packed SPS/PPS/Slice headers when requested by `VAConfigAttribEncPackedHeaders`.
   - **Zero B-Frames:** `ip_period = 1`, `max_num_ref_frames = 1` (`I`/`P` only, zero reordering latency).
   - **Hardware Rate Control (BRC) & Live Bitrate Updates:** Dynamically negotiates `VA_RC_CBR` $\rightarrow$ `VA_RC_VBR` $\rightarrow$ `VA_RC_CQP` (clamping target bitrate to `[500_000, 25_000_000]` bps) and submits `VAEncMiscParameterRateControl` (`min_qp = 20`, `window_size = 250 ms`, `disable_bit_stuffing = 1` for compact static repeats), `VAEncMiscParameterHRD` (`buffer_size = (bitrate / 4).max(125_000)`, `initial_buffer_fullness = buffer_size / 2`), `VAEncMiscParameterFrameRate`, and (when advertised by `VAConfigAttribMaxFrameSize`) `VAEncMiscParameterMaxFrameSize` (`max_frame_bits = (bitrate / 5).max(400_000)` bits). For closed-loop ABR (`H264VideoEncoder::update_bitrate`), VA-API, OpenH264 (`ENCODER_OPTION_BITRATE`), and `libx264` (`x264_encoder_reconfig`) all update target bitrate in place without tearing down the encoder context; see [v0.2-adaptive-audio-timing.md](v0.2-adaptive-audio-timing.md) §3.
   - Retains the most recently rendered `NV12` `VASurface` so the static-screen keepalive timer (§5.2) can re-encode it directly on the GPU with zero PipeWire traffic.

### 3.3 Annex-B to `PixelFormat::H264Avcc` Normalization & `CodecData` Extraction
`VA-API`, `libopenh264.so`, and runtime-loaded `libx264` all emit Annex-B NALUs (`00 00 00 01` / `00 00 01`). The shared normalizer in `throwbeam-linux`:
1. Extracts active SPS (`nal_unit_type = 7`) and PPS (`nal_unit_type = 8`) NALUs and builds the ISO/IEC 14496-15 `avcC` decoder configuration record (`throwbeam_core::build_avcc_record`) emitted as `packetType = 0x01` (`CodecData`) before every IDR keyframe (with matching `networkTime`).
2. Rewrites VCL slice/IDR NALUs in a single pass into 4-byte Big-Endian length-prefixed AVCC (`PixelFormat::H264Avcc`) directly into `FramePoolRingBuffer::push_encoded_slice`, stripping SEI/AUD/filler NALUs.

---

## 4. Zero-DSP PipeWire Audio Rate Match, `throwbeam_virtual_sink` & Per-App Isolation

`PipeWireAudioCapture` captures desktop or single-application audio and feeds exact `352`-sample (`1408`-byte) stereo `S16LE` frames into `throwbeam_core::AudioFramer`. In standalone audio-only sessions (`--audio-only` or audio-only speakers), `LinuxCastPipeline` bypasses `xdg-desktop-portal` ScreenCast and video encoding entirely while driving `PipeWireAudioCapture` directly; see [v0.2-adaptive-audio-timing.md](v0.2-adaptive-audio-timing.md) §1.2.

### 4.1 Native `48,000 Hz F32LE -> S16LE` Zero-Resample Capture (with Automatic `44,100 Hz` Fallback)
Linux desktops, browsers, and audio DSP tools run PipeWire's graph clock natively at `48,000 Hz` (`F32LE`). ThrowBeam creates an ephemeral virtual output sink named `throwbeam_virtual_sink` (`object.linger = "false"`, consistent `node.name` so WirePlumber remembers the user's preferred TV output volume across sessions and automatically removes the sink on stop; controlled directly by `throwbeam-gui`'s volume slider via `wpctl`/`pactl`).

ThrowBeam negotiates `48,000 Hz` lossless audio (`0x100000` ALAC / `0x8000` LPCM) whenever advertised in `GET /info` (`1024/48000` = `21.33 ms` `NODE_LATENCY`, `SPA_AUDIO_FORMAT_F32_LE`, `rate = 48000`), achieving **zero sample-rate conversion** end-to-end and linear `F32LE -> S16LE` unity conversion across `[-1.0, +1.0]` (**`0 dB` bit-exact default**; opt-in `--tv-boost` for `+4.5 dB` soft-knee makeup gain). When a receiver falls back to `44,100 Hz` (`0x40000`) during RTSP Phase 2 `SETUP`, `LinuxCastPipeline::set_audio_sample_rate(44_100)` reconfigures PipeWire capture to `rate = 44100` (`1024/44100`, `resample.quality = "10"`).

### 4.2 `AudioIsolationTarget` Routing & WirePlumber Leak Guard
`pw_audio.rs` exposes `list_audio_targets() -> Result<Vec<PipeWireAudioTarget>, CoreError>` to snapshot active PipeWire `Stream/Output/Audio` nodes (`object_serial: u64`, `node_id: u32`, `pid: Option<u32>`, `app_name: String`, `binary: Option<String>`), used by `throwbeam-cli audio-targets` and `--audio-app` target resolution.

`PipeWireAudioCapture` routes audio based on `AudioIsolationTarget` with a strict **WirePlumber Leak Guard**:

| CLI `--audio-app` Value | `AudioIsolationTarget` Variant | PipeWire Stream Properties & Leak Guard |
| :--- | :--- | :--- |
| *(omitted / default)* | `SystemMix { mute_local_speakers: false }` | Captures via ephemeral `throwbeam_virtual_sink` / sink monitor with `stream.capture.sink = "true"` and `node.passive = "true"`. |
| `none` / `muted` | *(audio capture disabled)* | No PipeWire audio stream is opened; `AirPlay2Session` streams video-only without wasting CPU/UDP. |
| `<numeric PID>` | `ApplicationProcess { pid, binary_name: None }` | Resolves matching `Stream/Output/Audio` node `object.serial` and connects with `target.object = "<object.serial>"`, `stream.capture.sink = "true"`, `node.passive = "true"`, and **`node.dont-reconnect = "true"`** so WirePlumber never auto-relinks to full desktop mix or a microphone if the target app pauses or exits. |
| `<app name>` | `ApplicationProcess { pid: 0, binary_name: Some(name) }` or resolved `PipeWireNode` | Case-insensitive match against `application.name` / `application.process.binary` / `node.name`, targeting its `object.serial` with `target.object = "<object.serial>"`, `stream.capture.sink = "true"`, `node.passive = "true"`, and **`node.dont-reconnect = "true"`**. |

### 4.3 `352`-Sample (`1408`-Byte) Quantum Accumulator & `AudioFramer`
- Because PipeWire graph quanta may vary (`256`, `512`, or `1024` samples), the PipeWire audio callback converts incoming `F32LE` stereo samples linearly to `S16LE` (`0 dB` unity), appends into a fixed accumulator, and slices exact `RAW_PCM_FRAME_BYTES = 1408` byte chunks (`352 samples * 2 ch * 2 B`), pushing each `AudioFrame` into a lock-free `ZeroCopyRingBuffer<AudioFrame, 64>`.
- The Tokio driver pops each `AudioFrame` and calls `session.handle_input(now_ns, ProtocolInput::EnqueueAudioFrame { payload, is_pcm_s16le: true }, &mut rng)` which runs:
  1. Pure `0 dB` bit-exact unity passthrough by default (or optional `+4.5 dB` soft-knee `apply_tv_loudness_gain` when `--tv-boost` is explicitly enabled),
  2. Lossless payload framing: Apple 23-bit verbatim ALAC (`1408 B -> 1416 B` at `48 kHz` or `44.1 kHz`) or RFC 3551 `L16` LPCM (`1408 B` Big-Endian at `48 kHz`),
  3. RFC 2198 RED (`PT = 97`) + `ChaCha20-Poly1305` encryption,
  4. 512-slot `RetransmitRingBuffer` (`0xD5` / `0xCD` $\rightarrow$ `0xD6` NACK recovery).

---

## 5. Lock-Free A/V Sync, Static-Screen Keepalive (`tvOS 27.2`) & Single-Owner `TokioAirPlay2Client`

### 5.1 Shared Timeline Authority (`TimingClock`) & Outbound-Only `"PTP"` Primary + Unprivileged `"NTP"` Fallback
- `TimingClock` is shared across capture, encoding, `ClockSyncMachine`, and `AirPlay2Session` via `Arc<TimingClock>`.
- **Default Outbound-Only `"PTP"` Mode (`TimingProtocolPreference::PtpWithNtpFallback`, `"auto"`):**
  - On PTP-capable receivers (`FeatureSupportsPTP`), negotiates `"timingProtocol": "PTP"` (`SupportsClockPortMatchingOverride: true`) without requiring privileged `:319`/`:320` binds or inbound firewall pinholes, continuously transmitting `28`-byte `0xD7` PTP `TimeAnnounce` packets every `1000 ms` on `AudioControlUdp` and issuing staggered `4.0 s` in-session `OPTIONS *` timing probes whenever `POST /feedback` omits `X-Apple-RequestReceivedTimestamp`.
- **Automatic Unprivileged `"NTP"` Fallback (or Explicit `THROWBEAM_TIMING_PROTOCOL=ntp`):**
  - If a receiver lacks `FeatureSupportsPTP`, rejects/downgrades Phase 1 `"PTP"`, or when `"NTP"` is explicitly selected, `RtspSignalingMachine` pre-binds unprivileged `TimingUdp` (`IP_TOS = 0xB8`), negotiates `"timingProtocol": "NTP"` in Phase 1 `SETUP`, answers incoming `32`-byte `0xD2` probes with `32`-byte `0xD3` replies on `TimingUdp` (including during Phase 1 `SETUP`), and transmits `20`-byte `0xD4` NTP `TimeAnnounce` packets every `1000 ms` on `AudioControlUdp` anchored dynamically to the negotiated sample rate (`initial_rtp_ts = 48000` with `4800`-sample `100 ms` lead at `48 kHz`, or `44100` / `4410` at `44.1 kHz`).

### 5.2 Static-Screen Keepalive for `tvOS 27.2`
Wayland PipeWire `ScreenCast` is **damage-driven** and drops to `0 fps` whenever the desktop or window is static. Meanwhile, `AppleTV11,1` (`tvOS 27.2`) advertises `keepAliveSendStatsAsBody = True` in `GET /info` and disconnects sessions whose control or video stream goes silent.

ThrowBeam enforces **dual-layer static-screen keepalive**:
1. **Control-Channel 2-Second `/feedback` bplist Heartbeat (`RtspSignalingMachine` + `TokioAirPlay2Client`):**
   - `DiscoveredDevice` records `keep_alive_send_stats_as_body: bool` from `GET /info` (`keepAliveSendStatsAsBody`).
   - Every `FEEDBACK_INTERVAL_NS = 2_000_000_000 ns` (`2.0 s`), `RtspSignalingMachine::handle_timeout` emits `POST /feedback RTSP/1.0` over the HAP-encrypted `ControlTcp` channel (attaching the compact bplist stats body when requested).
2. **Video-Channel `10 Hz` (`100 ms`) Static-Screen `VASurface` Refresh & Wall-Clock Bounded IDR Cadence (`throwbeam-linux` Encoder Worker):**
   - `LinuxCastPipelineConfig::default()` sets `static_keepalive_interval = Duration::from_millis(100)` (`10 Hz` default in `linux/src/pipeline.rs`).
   - Whenever PipeWire delivers no new frame for `100 ms`, the encoder worker re-encodes the cached `VASurface` (or `I420` buffer for OpenH264 / `libx264`) with `disable_bit_stuffing = 1` and filler/AUD/SEI stripping so static repeat frames remain compact (`< 2 KiB`), suppressing repeats atomically via `VideoSourceWatchState` if a shared window closes or capture mode hot-swaps.
   - `MAX_IDR_INTERVAL = 2.0 s` enforces a wall-clock IDR keyframe at least every `2.0 s` regardless of VFR capture rate, pairing an `avcC` `CodecData` (`0x01`) packet with the exact `network_time` of **every** IDR keyframe.

### 5.3 Single-Owner Async Loop (`TokioAirPlay2Client`) & Lock-Free `EngineTelemetry`
`throwbeam-cli cast` and `throwbeam-gui` drive `TokioAirPlay2Client<AirPlay2Session, OsRng>` on a single Tokio task using `tokio::select! biased`:
1. Protocol deadlines (`poll_timeout()`: `120 ms` cipher probe, `1000 ms` NTP/PTP `TimeAnnounce`, `2000 ms` `/feedback` bplist heartbeat, optional `4000 ms` `OPTIONS *` probe in PTP mode).
2. Inbound `TimingUdp` (`0xD2 -> 0xD3`), `AudioControlUdp` (`0xD5` / `0xCD` NACK $\rightarrow$ immediate `0xD6` retransmit), and `ControlTcp`/`EventTcp`/`VideoTcp` reads.
3. Lock-free `ZeroCopyRingBuffer<AudioFrame, 64>` pop (prioritized ahead of video).
4. Lock-free `FramePoolRingBuffer<16>::pop_with_slice` pop (`16.67 ms` active / `100 ms` static keepalive, emitting paired `0x01` `CodecData` before every IDR keyframe).
5. Graceful shutdown $\rightarrow$ `client.request_teardown().await` (clean Dual `TEARDOWN`).

All runtime metrics (capture fps, encode latency µs, encoder backend, static-keepalive repeats, video frames/bytes, audio format/sample rate/packets/NACKs/retransmits, NTP/PTP timing mode, Wi-Fi RSSI, ring-buffer overruns) are published into a lock-free `Arc<EngineTelemetry>` (`AtomicU64` / `AtomicU32` counters) read at 4 Hz by `throwbeam-gui`'s expandable **Stream Diagnostics** drawer in the Control Sheet with zero lock contention.

---

## 6. CLI Interface & Verification Gate

### 6.1 `throwbeam-cli cast` Interface
```bash
throwbeam-cli cast \
  [--target 192.0.2.50:7000 | --demo-sink] \
  [--monitor | --window | --virtual <WxH[@Hz]> | --audio-only] \
  [--audio-app <name|pid|none>] \
  [--quality <auto|1080p60|1080p30|720p60>] \
  [--fps <1..60>] \
  [--encoder <auto|vaapi|openh264|x264|nvenc>] \
  [--duration-secs <N>] \
  [--no-restore-token] \
  [--tv-boost] \
  [--pin <4-DIGIT> | --transient] \
  [--cred-file <PATH>]
```
- Defaults: `--monitor`, `--audio-app` omitted (`SystemMix` via `throwbeam_virtual_sink`, `48 kHz` native `0 dB`), `--fps 60`, `--encoder auto` (`VaApiHardware` $\rightarrow$ `CiscoOpenH264Fallback` $\rightarrow$ `X264Fallback` when `x264-dlopen` is enabled), unlimited duration until `Ctrl-C` (unless `--duration-secs` is provided).
- Uses concurrent Avahi D-Bus + shared `:5353` mDNS / `probe_direct_ip_async` + `AirPlay2Session` + `TokioAirPlay2Client` exclusively.

### 6.2 Verification Gate (`Ubuntu Wayland / Intel Gen Graphics` → `AppleTV11,1`)
1. **Static, Doc & License Checks:**
   - `cargo test --workspace --all-features --locked`
   - `cargo test -p throwbeam-core --no-default-features --locked`
   - `cargo test -p throwbeam-linux --no-default-features --locked`
   - `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
   - `cargo clippy -p throwbeam-linux --no-default-features --all-targets --locked -- -D warnings`
   - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`
   - `RUSTDOCFLAGS="-D warnings" cargo doc -p throwbeam-linux --no-deps --no-default-features --locked`
   - `cargo check --workspace --examples --benches --all-features --locked`
   - `cargo deny check advisories bans licenses sources`
2. **Deterministic Unit Tests (No Display/Hardware Required):**
   - Per-mode `restore_token` load/save/revoke cycle in a temp `$XDG_STATE_HOME` (`portal_restore_token_monitor`, `portal_restore_token_virtual`, and `PersistMode::DoNot` for `SingleWindow`).
   - VPP aspect-ratio letterbox rectangle math for odd dimensions (`1137x843`, `501x999`, ultrawide `3440x1440`, portrait `721x1281` $\rightarrow$ even `1920x1080` / `1280x720`).
   - Annex-B $\rightarrow$ AVCC single-pass normalizer + `avcC` SPS/PPS extractor.
   - `352`-sample (`1408`-byte) audio quantum accumulator across variable PipeWire chunk sizes (`256`, `512`, `1024`, odd remainders) and `F32LE -> S16LE` unity conversion.
   - `RtspSignalingMachine` 2-second `/feedback` bplist body generation and `"NTP"` primary + `"PTP"` fallback transitions (deterministic socketless tests in `core/`).
   - Static-screen idle keepalive cadence trigger (`100 ms` = `10 Hz` default, plus `<= 2.0 s` wall-clock IDR enforcement at low VFR).
3. **Hardware-in-the-Loop Live Gate (`AppleTV11,1`, e.g. `192.0.2.50:7000`):**
   - `throwbeam-cli cast --target 192.0.2.50:7000 --monitor` (`1080p60` VA-API `renderD128` + `48 kHz` `SystemMix` audio): verify live video & synced audio on TV, hold static screen for `> 15 s` with zero disconnects (`POST /feedback` bplist 200 OK + `10 Hz` `VASurface` repeats), clean `Ctrl-C` Dual `TEARDOWN`.
   - `throwbeam-cli cast --target 192.0.2.50:7000 --window --audio-app <app>`: resize window continuously through odd pixel dimensions (verify zero VA-API crashes and clean letterboxing) and verify per-app audio isolation.
   - `throwbeam-cli cast --target 192.0.2.50:7000 --monitor --audio-app none --encoder openh264`: verify `libopenh264.so` fallback and muted video-only path.
