# ThrowBeam — Workspace Architecture & Engineering Guide

This document describes the repository layout, architectural invariants, and clean-room engineering standards for **ThrowBeam** (`GPL-3.0-or-later`, `Copyright (c) 2026 juracm`), a pure-Rust Linux-to-AirPlay 2 wireless display engine built around a deterministic `sans-I/O` protocol core and a zero-copy Wayland/PipeWire capture pipeline.

---

## 1. Crate Layout & Responsibilities

All four workspace crates are licensed under `GPL-3.0-or-later` (`Copyright (c) 2026 juracm`) and target **Rust `>= 1.89`** (`rust-version = "1.89"`).

- **`core/` (`throwbeam-core`, Rust library name `throwbeam_core`):**
  - **Strict `sans-I/O` protocol core:** All AirPlay 2 state machines — HomeKit HAP `pair-setup` (`M1`–`M6`) and `pair-verify` (`V1`–`V4`), `ChaCha20-Poly1305` RTSP framing, unprivileged `"timingProtocol": "NTP"` primary clock synchronization (`TimingUdp` `0xD2 -> 0xD3` responder + `0xD4` `TimeAnnounce`) with automatic `"PTP"` fallback (`0xD7` `TimeAnnounce` + staggered `OPTIONS *` timing probes), `streamType = 110` 128-byte video framing, and `streamType = 96` `48 kHz` / `44.1 kHz` ALAC/LPCM + RFC 2198 RED audio framing (`0 dB` bit-exact default, opt-in `--tv-boost`) — accept injected bytes, monotonic timestamps (`TimestampNs`), and RNG (`DeterministicRng` / `OsRng`) via `handle_input` / `poll_output` / `poll_timeout` / `handle_timeout`.
  - **Async I/O driver (`runtime-tokio` feature):** `TokioAirPlay2Client` owns the TCP/UDP sockets (`ControlTcp`, `EventTcp`, `VideoTcp` with `IP_TOS = 0x88`, `AudioDataUdp` / `AudioControlUdp` / `TimingUdp` with `IP_TOS = 0xB8`) and drives `AirPlay2Session`.
  - **Discovery & loopback:** UFW-safe shared `0.0.0.0:5353` (`SO_REUSEADDR`-only) multi-interface `QM` IPv4 mDNS discovery, Direct-IP Travel Mode (`GET /info`), macOS receiver exclusion, lock-free SPSC ring buffers (`ZeroCopyRingBuffer`, `FramePoolRingBuffer`), and the in-process `DemoLoopbackReceiver` (`--demo-sink`).
  - **Driver policy:** `throwbeam-linux`, `throwbeam-gui`, and `throwbeam-cli` (`discover`, `pair`, `test-pattern`, `cast`) drive `AirPlay2Session` + `TokioAirPlay2Client` exclusively. Legacy blocking `std::net` wrappers in `core/` (`PairSetupClient`, `PairVerifyClient`, `RtspSessionManager`, `AirPlay2Sink`, etc.) are marked `#[deprecated]` and retained only for external backwards compatibility. All new code MUST use `AirPlay2Session` + `TokioAirPlay2Client`.
- **`linux/` (`throwbeam-linux`):**
  - Wayland ScreenCast portal via `ashpd 0.14` (`default-features = false, features = ["tokio", "wayland", "screencast"]`) with per-mode `restore_token` storage (`portal_restore_token_monitor`, `portal_restore_token_virtual`) and `PersistMode::DoNot` for `SingleWindow`.
  - Concurrent Linux `org.freedesktop.Avahi` D-Bus IPv4 fast-path discovery (`linux/src/avahi.rs`).
  - Non-blocking PipeWire `0.10` `DMA-BUF` video capture (`StreamRc` + `pw::channel` async buffer return via `BlitCompletionSignal`, `F_DUPFD_CLOEXEC`) and native `48 kHz F32LE -> S16LE` audio capture via ephemeral `throwbeam_virtual_sink` (automatic `44.1 kHz` fallback + per-app `node.dont-reconnect = "true"` isolation).
  - Runtime `dlopen` H.264 encoders: direct VA-API (`libva.so.2` + `libva-drm.so.2`, `VAEntrypointVideoProc` VPP letterboxing + `VAEntrypointEncSliceLP`/`VAEntrypointEncSlice` + hardware BRC `CBR -> VBR -> CQP`), Cisco BSD `libopenh264.so` software fallback, and NVENC trait stub.
  - Lock-free `FramePoolRingBuffer<16>` (`2 MiB` slots), `10 Hz` (`100 ms`) static-screen keepalive default, `<= 2.0 s` wall-clock IDR cadence, `/proc/net/wireless` initial resolution selection (`1080p` vs `720p`), and privacy-redacted `doctor` diagnostics.
- **`cli/` (`throwbeam-cli`):**
  - Subcommands: `discover`, `pair`, `test-pattern`, `cast` (`AirPlay2Session` + `TokioAirPlay2Client`, including `--demo-sink`), `audio-targets`, and `doctor` (`throwbeam-cli doctor --bundle` / `--json`). Supports `THROWBEAM_TIMING_PROTOCOL` override.
- **`gui/` (`throwbeam-gui`):**
  - Pure-Rust two-tier Linux desktop UI built on `ksni 0.3.7` (`org.kde.StatusNotifierItem` + `DBusMenu`) and `iced 0.14` (`default-features = false, features = ["tokio", "tiny-skia", "wayland", "svg", "crisp"]` — zero `wgpu`, zero GTK/C bindings), driving `AirPlay2Session` + `TokioAirPlay2Client` exclusively.
  - **Tier 1 (Tray daemon & single-instance activation):** Runs windowless in the system top bar with 0 MB VRAM and 0 idle ticks/sec, using single-instance Unix-socket activation (`$XDG_RUNTIME_DIR/throwbeam/gui.sock`) so re-launching raises the existing Control Sheet instead of spawning a duplicate tray daemon.
  - **Tier 2 (ThrowBeam Control Sheet & Modals):** On-demand `iced` windows for the Control Sheet (`--inspector` / `--controls`: live receiver list, live capture-mode hot-swap, single-window close auto-fallback to Mirror Display, PipeWire volume slider via `wpctl`/`pactl`, expandable 4 Hz Stream Diagnostics drawer, Copy Doctor Bundle), Direct-IP Connect modal, 4-digit PIN entry modal, and automatic launch fallback when `org.kde.StatusNotifierWatcher` is absent.
  - **Localization (`gui/src/i18n.rs`):** Compile-time exhaustive 8-language desktop UI localization (`en`, `es`, `fr`, `de`, `pt`, `it`, `zh`, `ja`) with automatic POSIX/XDG locale detection, live tray switcher, and `--lang` override.

---

## 2. Explicit Scope Boundaries & Non-Goals

- **No license-key gating or DRM:** No license keys, hardware fingerprinting, trial timers, or DRM circumvention in the open-source codebase.
- **No GTK/C GUI toolkits or `.rpm` packaging:** Pure-Rust `ksni` + `iced` (`tiny-skia`) is the sole GUI stack. Ubuntu `.deb` packaging (`amd64` + `arm64`, `scripts/build-deb.sh` + `.github/workflows/release.yml`) and Flathub-ready Flatpak packaging (`x86_64` + `aarch64`, `packaging/flatpak/` + `.github/workflows/flatpak.yml`) are in scope for `v0.1.0`; `.rpm` packaging remains out of scope.
- **Linux Wayland/PipeWire only:** No Windows, macOS, Android, or iOS capture backends.

---

## 3. Engineering Standards & Verification Invariants

1. **Error Handling & Panic Hygiene:**
   - `#![deny(clippy::unwrap_used)]` and `#![cfg_attr(not(test), deny(clippy::expect_used))]` are enforced workspace-wide.
   - `throwbeam-core` and `throwbeam-linux` MUST return typed `CoreError` (`thiserror`); `anyhow` is permitted only in binary crates (`cli/`, `gui/`).
2. **Deterministic Testing & Benchmarking:**
   - Every `sans-I/O` protocol transition, cipher framing path, and timing fallback must have deterministic socketless unit tests in `core/` using injected bytes, timestamps, and `DeterministicRng`.
   - `core/benches/` tracks `ChaCha20-Poly1305` RTSP/video framing throughput and zero-copy ring-buffer latency via `criterion`.
3. **`iced_tiny_skia` Rendering Invariants (`gui/`):**
   - Keep `shadow: Shadow::default()` and opaque `Background::Color` across UI widgets so `iced_tiny_skia` partial-damage redraws never bleed unclipped shadow pixels; verify with `gui/src/render_audit.rs`.
4. **Verification Gate:**
   ```bash
   source scripts/dev-env.sh
   cargo fmt --all -- --check
   cargo test --workspace --all-features --locked
   cargo test -p throwbeam-core --no-default-features --locked
   cargo test --doc --workspace --all-features --locked
   cargo test --doc -p throwbeam-core --no-default-features --locked
   cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
   cargo check --workspace --examples --benches --all-features --locked
   cargo deny check advisories bans licenses sources
   ```

---

## 4. Clean-Room, Legal & Codec Guardrails

1. **Permissive Third-Party Dependencies Only:** While ThrowBeam itself is licensed under `GPL-3.0-or-later` (`Copyright (c) 2026 juracm`), all third-party dependencies MUST remain strictly permissive and pass `cargo deny check advisories bans licenses sources` against [deny.toml](deny.toml) to preserve clean-room independence and sole-author commercial dual-licensing rights. Never reference, copy, translate, or link external GPL, LGPL, or AGPL code (such as `UxPlay` or GStreamer `gst-plugins-ugly`).
2. **Clean-Room Protocol Implementation:** Never extract, embed, or use proprietary firmware blobs, dumped keys, or leaked SDK secrets. Use standard RFC cryptographic primitives only (`SRP-6a` RFC 5054 3072-bit, `X25519`, `Ed25519`, `ChaCha20-Poly1305`, `AES-128-CTR`, `HKDF-SHA512`) and keep all wire behavior documented in `docs/protocol-specs/`.
3. **Zero Patent-Encumbered Codec Bundling:** Never bundle or link `x264`, `x265`, `fdk-aac`, or patent-encumbered software encoders. Hardware encode uses runtime `dlopen` VA-API (`libva-drm.so.2`) with runtime-loaded Cisco BSD `libopenh264.so` as software fallback.
4. **Respect Content DRM:** Never bypass DRM or protected-content flags.
5. **Trademark & Brand Hygiene:** Never use Apple trademarks, AirPlay triangle icons, `[tv]` badges, or Apple marketing terms in package names, icons, themes, or UI headers. Keep identifiers under `ThrowBeam` / `com.throwbeam.*` and refer to AirPlay 2 receiver compatibility descriptively.
