# Changelog

All notable changes to **ThrowBeam** (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
  - Windowless `ksni 0.3.7` top-bar tray daemon + `iced 0.14` (`tiny-skia`, 0 MB VRAM) ThrowBeam Control Sheet (`--inspector` / `--controls`), single-instance Unix-socket activation (`$XDG_RUNTIME_DIR/throwbeam/gui.sock`, so re-launching raises the existing Control Sheet instead of spawning a duplicate tray daemon), live capture-mode hot-swap, automatic single-window close fallback to Mirror Display, PipeWire volume slider (`wpctl`/`pactl`), Connect by IP modal, 4-digit PIN entry modal, expandable 4 Hz Stream Diagnostics drawer, Copy Doctor Bundle, and desktop launcher assets (`assets/com.throwbeam.ThrowBeam.desktop` + `assets/com.throwbeam.ThrowBeam.svg`).
- **Ubuntu `.deb` Packaging & Release Automation:**
  - Unified Ubuntu `.deb` package builder (`scripts/build-deb.sh`) shipping `throwbeam-gui`, `throwbeam-cli`, desktop entry, scalable SVG icon, AppStream metadata (`packaging/deb/com.throwbeam.ThrowBeam.metainfo.xml`), Debian DEP-5 `copyright`, and manpages (`throwbeam-gui(1)`, `throwbeam-cli(1)`) with `libpipewire-0.3-0t64 | libpipewire-0.3-0` compatibility across Ubuntu 24.04 LTS–26.10.
  - Automated `ubuntu-24.04` GitHub Release workflow (`.github/workflows/release.yml`) with `lintian --fail-on error`, `SHA256SUMS.txt` verification, live `apt` install/smoke-test/remove verification, and GitHub Release publishing on `v*` tags.

[0.1.0]: https://github.com/juracm/throwbeam/releases/tag/v0.1.0
