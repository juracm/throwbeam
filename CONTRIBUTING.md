# Contributing to ThrowBeam

Thank you for your interest in contributing to **ThrowBeam**!

Please review our [Code of Conduct](CODE_OF_CONDUCT.md) and [Security Policy](SECURITY.md) before participating. This guide covers ThrowBeam's licensing and clean-room rules, workspace architecture, scope boundaries, engineering invariants, development setup, and verification gates.

## Clean-Room & Licensing Guardrails

ThrowBeam (`Copyright (c) 2026 juracm`) is licensed under **GPL-3.0-or-later** (see [LICENSE](LICENSE)). All contributions MUST adhere to the following non-negotiable standards:

1. **Permissive Third-Party Dependencies Only:** Every third-party crate in the dependency graph must pass `cargo deny check advisories bans licenses sources` against [deny.toml](deny.toml). Never reference, copy, translate, or link external GPL, LGPL, or AGPL code or bindings (such as `UxPlay` or GStreamer `gst-plugins-ugly`), preserving ThrowBeam's clean-room independence and sole-author commercial dual-licensing rights.
2. **No Patent-Encumbered Codec Bundling:** Never bundle or statically/dynamically link `x264`, `x265`, `fdk-aac`, or GStreamer `gst-plugins-ugly` at build time. Hardware encoding uses runtime `dlopen` of system VA-API (`libva-drm.so.2`), falling back to runtime-loaded Cisco BSD `libopenh264.so` and (when the `x264-dlopen` default Cargo feature is enabled on `throwbeam-linux`) optional runtime `dlopen` of host or Flatpak `codecs-extra` `libx264`. Disable `x264-dlopen` with `--no-default-features` for pure non-GPL builds (VA-API + Cisco OpenH264 only).
3. **Clean-Room Protocol Implementation:** Never extract, embed, or use proprietary firmware blobs, dumped receiver keys, or leaked SDK secrets. Use standard RFC cryptographic primitives only (`SRP-6a` RFC 5054 3072-bit, `X25519`, `Ed25519`, `ChaCha20-Poly1305`, `AES-128-CTR`, `HKDF-SHA512`) and keep wire and pipeline behavior documented in [docs/protocol-specs/airplay2-wire-spec.md](docs/protocol-specs/airplay2-wire-spec.md) and [docs/protocol-specs/linux-capture-pipeline.md](docs/protocol-specs/linux-capture-pipeline.md).
4. **Respect Content DRM:** Never bypass DRM or protected-content flags.
5. **Trademark & Brand Hygiene:** Never use Apple trademarks, AirPlay triangle icons, `[tv]` badges, or Apple marketing terms in package names, icons, themes, or UI headers. Keep identifiers, D-Bus namespaces (`com.throwbeam.*`), and binary names strictly under `ThrowBeam`, and refer to AirPlay 2 receiver compatibility descriptively.

### Contributions & Dual-Licensing

By submitting a pull request, you agree that your contribution is licensed under **GPL-3.0-or-later**. To allow ThrowBeam to maintain commercial dual-licensing options alongside the open-source `GPL-3.0-or-later` release, non-trivial external pull requests may require a contributor license agreement (CLA) before merge.

## Workspace Architecture & Crate Responsibilities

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
  - Runtime `dlopen` H.264 encoders: direct VA-API (`libva.so.2` + `libva-drm.so.2`, `VAEntrypointVideoProc` VPP letterboxing + `VAEntrypointEncSliceLP`/`VAEntrypointEncSlice` + hardware BRC `CBR -> VBR -> CQP`), Cisco BSD `libopenh264.so` software fallback, optional runtime-loaded `libx264` software fallback (`x264-dlopen` default Cargo feature; disable via `--no-default-features` for non-GPL builds; never linked or bundled), and NVENC trait stub.
  - Lock-free `FramePoolRingBuffer<16>` (`2 MiB` slots), `10 Hz` (`100 ms`) static-screen keepalive default, `<= 2.0 s` wall-clock IDR cadence, `/proc/net/wireless` initial resolution selection (`1080p` vs `720p`), and privacy-redacted `doctor` diagnostics.
- **`cli/` (`throwbeam-cli`):**
  - Subcommands: `discover`, `pair`, `test-pattern`, `cast` (`AirPlay2Session` + `TokioAirPlay2Client`, including `--demo-sink`), `audio-targets`, and `doctor` (`throwbeam-cli doctor --bundle` / `--json`). Supports `THROWBEAM_TIMING_PROTOCOL` override.
- **`gui/` (`throwbeam-gui`):**
  - Pure-Rust two-tier Linux desktop UI built on `ksni 0.3.7` (`org.kde.StatusNotifierItem` + `DBusMenu`, using anonymous D-Bus mode with fallback for Flatpak/Snap sandboxes) and `iced 0.14` (`default-features = false, features = ["tokio", "tiny-skia", "wayland", "svg", "crisp"]` — zero `wgpu`, zero GTK/C bindings), driving `AirPlay2Session` + `TokioAirPlay2Client` exclusively.
  - **Tier 1 (Tray daemon & single-instance activation):** Runs windowless in the system top bar with 0 MB VRAM and 0 idle ticks/sec, using single-instance Unix-socket activation (`$XDG_RUNTIME_DIR/throwbeam/gui.sock`) so re-launching raises the existing Control Sheet instead of spawning a duplicate tray daemon.
  - **Tier 2 (ThrowBeam Control Sheet & Modals):** On-demand `iced` windows for the Control Sheet (`--inspector`, alias `--controls`: live receiver list, live capture-mode hot-swap, single-window close auto-fallback to Mirror Display, PipeWire volume slider via `wpctl`/`pactl`, expandable 4 Hz Stream Diagnostics drawer, and **Copy Report** button), Direct-IP Connect modal, 4-digit PIN entry modal, and automatic launch fallback when `org.kde.StatusNotifierWatcher` is absent.
  - **Localization (`gui/src/i18n.rs`):** Compile-time exhaustive 8-language desktop UI localization (`en`, `es`, `fr`, `de`, `pt`, `it`, `zh`, `ja`) with automatic POSIX/XDG locale detection, live tray switcher, and `--lang` override.

## Scope Boundaries & Non-Goals

- **No license-key gating or DRM:** No license keys, hardware fingerprinting, trial timers, or DRM circumvention in the open-source codebase.
- **No GTK/C GUI toolkits or `.rpm` packaging:** Pure-Rust `ksni` + `iced` (`tiny-skia`) is the sole GUI stack. Official packaging covers Ubuntu `.deb` (`amd64` + `arm64`, `scripts/build-deb.sh` + `.github/workflows/release.yml`) and Flatpak (`x86_64` + `aarch64`, `packaging/flatpak/` + `.github/workflows/flatpak.yml`); `.rpm` packaging remains out of scope.
- **Linux Wayland/PipeWire only:** No Windows, macOS, Android, or iOS capture backends.

## Engineering Standards

- **MSRV (`Rust >= 1.89`):** Keep workspace code compatible with `rust-version = "1.89"` (installed via `rustup`).
- **Error Handling & Panic Hygiene:** `#![deny(clippy::unwrap_used)]` and `#![cfg_attr(not(test), deny(clippy::expect_used))]` are enforced workspace-wide. `throwbeam-core` and `throwbeam-linux` MUST return typed `CoreError` (`thiserror`); `anyhow` is permitted only in binary crates (`cli/`, `gui/`).
- **Deterministic Testing & Benchmarking:** Every `sans-I/O` protocol transition, cipher framing path, and timing fallback must have deterministic socketless unit tests in `core/` using injected bytes, monotonic timestamps (`TimestampNs`), and `DeterministicRng`. `core/benches/` tracks `ChaCha20-Poly1305` RTSP/video framing throughput and zero-copy ring-buffer latency via `criterion`.
- **Async Driver Architecture:** All new networking code must drive `AirPlay2Session` + `TokioAirPlay2Client` exclusively (never the `#[deprecated]` blocking `std::net` wrappers).
- **`iced_tiny_skia` Rendering Invariants (`gui/`):** Keep `shadow: Shadow::default()` and opaque `Background::Color` across UI widgets so `iced_tiny_skia` partial-damage redraws never bleed unclipped shadow pixels; verify with `gui/src/render_audit.rs`.

## Development Setup

### 1. Toolchain (`Rust >= 1.89` via `rustup`)

Ubuntu 24.04's distribution `rustc` package is older than `1.89`. Install Rust via [`rustup`](https://rustup.rs/):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update stable
rustup component add clippy rustfmt
```

### 2. Linux Build & Runtime Dependencies

**Ubuntu / Debian:**

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential clang libclang-dev pkg-config \
  libpipewire-0.3-dev libspa-0.2-dev libwayland-dev libxkbcommon-dev \
  fonts-dejavu-core
```

For runtime testing on a desktop host, also ensure you have VA-API drivers (`intel-media-va-driver` or `mesa-va-drivers`), `avahi-daemon`, `xdg-desktop-portal` (+ compositor backend), `wireplumber` / `pulseaudio-utils`, and optionally Cisco OpenH264 `>= 2.6` (`libopenh264-8`) or system `libx264`.

**Fedora:**

```bash
sudo dnf install -y gcc clang clang-devel pkgconf-pkg-config \
  pipewire-devel wayland-devel libxkbcommon-devel dejavu-sans-fonts
```

**Arch Linux:**

```bash
sudo pacman -S --needed base-devel clang pkgconf pipewire wayland libxkbcommon ttf-dejavu
```

*(Note: `fonts-dejavu-core` ensures deterministic font metrics in headless `gui/src/render_audit.rs` tests.)*

### 3. Optional: Desktop Launcher for Source Builds

If you install binaries locally via `cargo install --path cli --locked && cargo install --path gui --locked`, you can also install the Wayland desktop entry and scalable icon so your desktop matches `com.throwbeam.ThrowBeam`:

```bash
install -Dm644 assets/com.throwbeam.ThrowBeam.desktop \
  ~/.local/share/applications/com.throwbeam.ThrowBeam.desktop
sed -i "s|^Exec=/usr/bin/throwbeam-gui|Exec=$HOME/.cargo/bin/throwbeam-gui|" \
  ~/.local/share/applications/com.throwbeam.ThrowBeam.desktop
install -Dm644 assets/com.throwbeam.ThrowBeam.svg \
  ~/.local/share/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg
```

## Verification Checklist

Before opening a [pull request](https://github.com/juracm/throwbeam/pulls) (or filing an [issue](https://github.com/juracm/throwbeam/issues)), run the full verification suite:

```bash
source scripts/dev-env.sh
cargo fmt --all -- --check
cargo test --workspace --all-features --locked
cargo test -p throwbeam-core --no-default-features --locked
cargo test -p throwbeam-linux --no-default-features --locked
cargo test --doc --workspace --all-features --locked
cargo test --doc -p throwbeam-core --no-default-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy -p throwbeam-linux --no-default-features --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc -p throwbeam-linux --no-deps --no-default-features --locked
cargo check --workspace --examples --benches --all-features --locked
cargo deny check advisories bans licenses sources
```

### Local Ubuntu `.deb` Packaging Verification

To build and validate the unified Ubuntu `.deb` package locally (requires `dpkg-dev`; install `desktop-file-utils`, `appstream`, and `lintian` for full metadata and policy checks):

```bash
# Build release binaries and package target/debian/throwbeam_<version>_<arch>.deb
./scripts/build-deb.sh

# Or reuse already-built target/release/{throwbeam-gui,throwbeam-cli} binaries
./scripts/build-deb.sh --skip-build

# Verify checksums
(cd target/debian && sha256sum -c SHA256SUMS.txt)
```

### Hardware-Free Testing (`--demo-sink`)

You do not need an Apple TV or external AirPlay 2 receiver to test the full Wayland + PipeWire + VA-API + `throwbeam-core` pipeline:

```bash
# End-to-end Wayland capture + VA-API + AirPlay 2 loopback
cargo run -p throwbeam-cli -- cast --demo-sink --monitor --duration-secs 10

# Pure throwbeam-core synthetic test pattern into loopback (headless / no Wayland required)
cargo run -p throwbeam-core --features runtime-tokio --example cast_test_pattern -- --demo-sink --duration-secs 3
```
