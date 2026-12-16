# Changelog

All notable changes to **ThrowBeam** (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Closed-Loop Adaptive Bitrate (ABR) & Quality Presets (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added a pure `sans-I/O` AIMD adaptive bitrate controller (`AdaptiveBitrateController`) and `StreamQualityPreset` profiles (`Auto`, `1080p60`, `1080p30`, `720p60`) that respond to transport write-latency spikes, audio NACK/retransmit bursts, and link pressure with multiplicative step-down, smooth stability-window recovery, and cooldown/hysteresis guards.
  - Implemented live mid-stream `H264VideoEncoder::update_bitrate` across all active Linux encoders — VA-API (in-place rate-control/HRD misc parameter updates without tearing down `VAContextID` or SPS/IDR state), Cisco OpenH264 (`ENCODER_OPTION_BITRATE`), and runtime-loaded `libx264` (`x264_encoder_reconfig`).
  - Added `--quality <auto|1080p60|1080p30|720p60>` to `throwbeam-cli cast`, a Quality preset selector and live bitrate/adaptation badges in the Control Sheet & Stream Diagnostics drawer, and matching translations across all 8 built-in GUI languages.
- **Audio-Only AirPlay 2 Casting & Speaker Discovery (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added receiver capability classification distinguishing display-and-audio receivers from audio-only AirPlay 2 speakers (HomePod, HomePod mini, AirPlay 2 speakers) discovered via `_airplay._tcp` and `_raop._tcp` feature masks, retaining audio-capable speakers instead of filtering them out for lacking screen mirroring while keeping macOS receivers excluded.
  - Added audio-only AirPlay 2 session mode streaming realtime lossless ALAC (`streamType = 96`) with live volume control and clock synchronization while skipping `streamType = 110` video setup and `xdg-desktop-portal` ScreenCast capture, backed by hardened standalone PipeWire audio-monitor capture (`linux/src/pw_audio.rs`), `--audio-only` in `throwbeam-cli cast`, and Audio-Only mode / speaker badges in the Control Sheet and tray.
- **Automatic NTP Timing Fallback & Third-Party TV Compatibility Hardening (`throwbeam-core`):**
  - Hardened pure-Rust (`#![forbid(unsafe_code)]`) AirPlay NTP timing fallback (`timingProtocol = "NTP"`) triggered automatically when a receiver lacks `SUPPORTS_PTP`, rejects PTP `SETUP`, or local PTP UDP ports `319`/`320` fail to bind or synchronize, with active clock-sync status (`PTP` / `NTP` / `NTP fallback`) surfaced in Stream Diagnostics.
  - Hardened feature-bitmask, TXT/`GET /info` binary-plist, RTSP (`SETUP`, `RECORD`, `SET_PARAMETER`), and transient/persistent HAP CoreUtils pairing tolerances for third-party AirPlay 2 TVs (Samsung, LG, Roku, Sony, and older Apple TVs), verified by a headless loopback receiver compatibility regression matrix (`core/tests/receiver_compat_matrix.rs`).
- **Upgraded `doctor` Diagnostics (`throwbeam-linux`, `throwbeam-cli`):**
  - Extended `throwbeam-cli doctor` (`--bundle` / `--json`) with non-destructive UDP `319`/`320` PTP vs. NTP timing-fallback checks, per-encoder dynamic bitrate readiness (VA-API, OpenH264, `libx264`), standalone PipeWire/PulseAudio monitor and `_airplay._tcp`/`_raop._tcp` discovery checks independent of Wayland ScreenCast, and privacy-redaction regression tests.
- **Protocol Specification Documentation (`docs/protocol-specs/`):**
  - Added [docs/protocol-specs/v0.2-adaptive-audio-timing.md](docs/protocol-specs/v0.2-adaptive-audio-timing.md) documenting audio-only AirPlay 2 sessions (`streamType = 96`), automatic PTP/NTP timing fallback with the third-party TV quirks matrix, and closed-loop ABR / encoder `update_bitrate` invariants, and cross-linked it from `airplay2-wire-spec.md` and `linux-capture-pipeline.md`.

### Changed
- **Dependencies & CI Maintenance:**
  - Updated Rust dependencies (`serde` / `serde_core` / `serde_derive` `1.0.229 -> 1.0.230`, synced with Flatpak offline `packaging/flatpak/cargo-sources.json`) and GitHub Actions workflow pins (`actions/checkout@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `actions/upload-pages-artifact@v5` with `include-hidden-files: true`, `actions/deploy-pages@v5`).
- **Website & README Demo Loop (`throwbeam.com`, `README.md`):**
  - Replaced the `<video>` demo embed with a 720p30 animated AVIF (`site/assets/demo-hd.avif`) with animated WebP fallback (`assets/demo.webp`) for universal autoplay on `throwbeam.com` and embedded the animated WebP demo directly in `README.md`.
- **Documentation, Packaging Metadata & Code Consolidation:**
  - Folded workspace architecture guidelines from `AGENTS.md` into `CONTRIBUTING.md`, renamed `docs/protocol-specs/m3-linux-capture-pipeline.md` to `docs/protocol-specs/linux-capture-pipeline.md` with v0.1.1 `libx264` fallback documentation, tightened public copy and consumer packaging descriptions, and added non-GPL `throwbeam-linux --no-default-features` checks to CI.
  - Deduplicated shared timing-protocol parsing and handshake timeout constants in `throwbeam-core` and cleaned up internal Rust docstrings and test-only items.

## [0.1.1] - 2026-12-07

### Added
- **Runtime `dlopen` `libx264` Software H.264 Fallback (`throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added optional runtime-loaded `libx264` (`X264_BUILD` 165/164/163) software H.264 encoding as the third tier in the automatic encoder cascade (`VA-API -> OpenH264 -> libx264`), enabled by default via the `x264-dlopen` Cargo feature (`--no-default-features` disables it for non-GPL builds).
  - Enables out-of-the-box software H.264 encoding inside the Freedesktop `25.08` Flatpak via Flathub's `org.freedesktop.Platform.codecs-extra` runtime extension — unlocking Fedora Asahi Remix (Apple Silicon ARM64, experimental), NVIDIA GPUs, Snapdragon X laptops, and VMs with zero bundled H.264 binaries.
  - Added `--encoder x264` (`libx264`) selection to `throwbeam-cli cast` and `libx264` availability reporting to `throwbeam-cli doctor`.
- **Website & Documentation (`throwbeam.com`):**
  - Added live demo video embed (`#demo`, `assets/demo.mp4` and `assets/demo-poster.jpg`), Fedora Asahi Remix (experimental) Flatpak `codecs-extra` guidance, and SEO / JSON-LD structured data and FAQ updates.

### Fixed
- **Flatpak & Snap Top-Bar Tray Icon (`throwbeam-gui`):**
  - Fixed `StatusNotifierItem` tray icon registration inside strict D-Bus sandboxes by using `ksni`'s `disable_dbus_name(true)` with automatic fallback and stderr error logging.

### Security
- Updated `serde_json` to `1.0.157` (resolving `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650`) and `pin-project-lite` to `0.2.19`.

## [0.1.0] - 2026-12-06

Initial open-source release (`GPL-3.0-or-later`, `Copyright (c) 2026 juracm`, MSRV Rust `1.89+`).

### Added
- **Pure `sans-I/O` AirPlay 2 Core (`throwbeam-core`):**
  - Deterministic socketless `AirPlay2Session` state machine (`handle_input` / `poll_output` / `poll_timeout` / `handle_timeout`) with HomeKit HAP `pair-setup` (`M1`–`M6`) and `pair-verify` (`V1`–`V4`), HAP `ChaCha20-Poly1305` RTSP control/event channels, `streamType = 110` 128-byte video framing (`ChaCha20-Poly1305` / `AES-128-CTR`), and `streamType = 96` lossless audio (`48 kHz` / `44.1 kHz` ALAC verbatim & `48 kHz` LPCM, `0 dB` unity default, opt-in `--tv-boost`, RFC 2198 RED, 512-slot NACK retransmit ring).
  - Unprivileged `"timingProtocol": "NTP"` primary clock synchronization (`TimingUdp` Phase 1 `timingPort` conntrack hole-punch + `0xD2 -> 0xD3` responder + `0xD4` `TimeAnnounce`) with automatic outbound-only `"PTP"` fallback (`0xD7` `TimeAnnounce` + staggered `OPTIONS *` timing probes on Phase 1 rejection or `3.5 s` firewalled NTP stall), universal handshake timeouts (`5 s` TCP connect, `6.0 s` RTSP step, `15 s` outer connecting budget), and `THROWBEAM_TIMING_PROTOCOL` override.
  - UFW-safe shared `0.0.0.0:5353` (`SO_REUSEADDR`) multi-interface `QM` IPv4 mDNS discovery, Direct-IP Travel Mode (`GET /info`), macOS receiver exclusion, lock-free SPSC ring buffers, `TokioAirPlay2Client` async driver (`runtime-tokio`), `criterion` benchmarks, and in-process `DemoLoopbackReceiver` (`--demo-sink`).
  - Atomic `0600` credential persistence (`CredentialVault`).
- **Zero-Copy Linux Capture & Encoding (`throwbeam-linux`):**
  - `ashpd 0.14` Wayland ScreenCast portal with per-mode `restore_token` storage (`portal_restore_token_monitor`, `portal_restore_token_virtual`, `PersistMode::DoNot` for `SingleWindow`).
  - Concurrent Linux `org.freedesktop.Avahi` D-Bus IPv4 fast-path discovery.
  - Non-blocking PipeWire `0.10` `StreamRc` `DMA-BUF` video capture with async `BlitCompletionSignal` buffer return and `F_DUPFD_CLOEXEC` descriptor safety.
  - Native `48 kHz F32LE -> S16LE` zero-resample audio capture via ephemeral `throwbeam_virtual_sink` with automatic `44.1 kHz` fallback and per-app isolation (`node.dont-reconnect = "true"`).
  - Runtime `dlopen` H.264 hardware encoder (VA-API `EncSliceLP`/`EncSlice`, VPP even-dimension letterboxing, hardware BRC `CBR -> VBR -> CQP`), Cisco BSD `libopenh264` software fallback with an OpenH264 `>= 2.6` ABI guard, `2 MiB` lock-free video ring slots, `10 Hz` (`100 ms`) static-screen keepalive default, `/proc/net/wireless` initial resolution selection, and privacy-redacted `doctor` report collector.
- **CLI (`throwbeam-cli`):**
  - Full subcommand suite: `discover`, `pair`, `test-pattern`, `cast` (including `--demo-sink`), `audio-targets`, and `doctor` (`--bundle` / `--json`).
- **Pure-Rust Desktop UI (`throwbeam-gui`):**
  - Windowless `ksni 0.3.7` top-bar tray daemon + `iced 0.14` (`tiny-skia`, 0 MB VRAM) ThrowBeam Control Sheet (`--inspector` / `--controls`), single-instance Unix-socket activation (`$XDG_RUNTIME_DIR/throwbeam/gui.sock`, so re-launching raises the existing Control Sheet instead of spawning a duplicate tray daemon), live capture-mode hot-swap, automatic single-window close fallback to Mirror Display, PipeWire volume slider (`wpctl`/`pactl`), Connect by IP modal, 4-digit PIN entry modal, expandable 4 Hz Stream Diagnostics drawer, and Copy Doctor Bundle.
  - Compile-time exhaustive 8-language GUI localization (`gui/src/i18n.rs`: English, Español, Français, Deutsch, Português, Italiano, 简体中文, 日本語) with automatic desktop locale detection, live tray language switcher, and `--lang` CLI override, paired with a localized `.desktop` entry (`assets/com.throwbeam.ThrowBeam.desktop`) and redesigned flat modern vector app icon (`assets/com.throwbeam.ThrowBeam.svg`).
- **Dual-Architecture Ubuntu `.deb` Packaging & Release Automation:**
  - Unified Ubuntu `.deb` package builder (`scripts/build-deb.sh`) shipping `throwbeam-gui`, `throwbeam-cli`, localized desktop entry, scalable SVG icon, AppStream metadata (`packaging/deb/com.throwbeam.ThrowBeam.metainfo.xml`), Debian DEP-5 `copyright`, and manpages (`throwbeam-gui(1)`, `throwbeam-cli(1)`) with `libpipewire-0.3-0t64 | libpipewire-0.3-0` compatibility across Ubuntu 24.04 LTS–26.10.
  - Automated dual-architecture GitHub Release workflow (`.github/workflows/release.yml`) building native `amd64` (`ubuntu-24.04`) and native `arm64` (`ubuntu-24.04-arm`, including native ARM64 workspace tests) `.deb` packages with `lintian --fail-on error`, combined `SHA256SUMS.txt` verification, live `apt` install/smoke-test/remove verification, and GitHub Release publishing on `v*` tags.
- **Flathub-Ready Offline Dual-Architecture Flatpak Packaging:**
  - Offline dual-architecture Flatpak manifest and tooling (`x86_64` on `ubuntu-24.04` + `aarch64` on `ubuntu-24.04-arm`) targeting Freedesktop `25.08` (`packaging/flatpak/com.throwbeam.ThrowBeam.yml`, zero-dependency `scripts/gen-flatpak-cargo-sources.py` + `packaging/flatpak/cargo-sources.json`, and `.github/workflows/flatpak.yml` with `appstreamcli validate --no-net`, `flatpak-builder-lint`, and sandboxed `.flatpak` bundle smoke tests).
- **Website, Branding & Community Metadata:**
  - Self-hosted zero-dependency `throwbeam.com` landing page (`site/` + `.github/workflows/pages.yml`), 1280×640 Open Graph / social preview banner (`assets/social-preview.png`), refreshed Control Sheet screenshots (`assets/screenshots/`), and GitHub Sponsors configuration (`.github/FUNDING.yml`).

[Unreleased]: https://github.com/juracm/throwbeam/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/juracm/throwbeam/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/juracm/throwbeam/releases/tag/v0.1.0
