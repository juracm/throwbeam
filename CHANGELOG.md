# Changelog

All notable changes to **ThrowBeam** (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.3] - 2026-12-21

### Changed
- **Freedesktop `26.08` Flatpak Runtime Upgrade (`packaging/flatpak/`, `.github/workflows/`):**
  - Upgraded the Flatpak runtime, SDK, and CI/Release builder images from Freedesktop `25.08` (`llvm21`) to `26.08` (`org.freedesktop.Platform//26.08`, `org.freedesktop.Sdk//26.08`, `org.freedesktop.Sdk.Extension.rust-stable//26.08`, `org.freedesktop.Sdk.Extension.llvm22//26.08`), eliminating the `flatpak-builder-lint` runtime update warning while preserving all sandbox permissions (`--socket=pulseaudio`, Wayland, PipeWire, DRI, Avahi, and `StatusNotifierWatcher`).
  - Installed the license file to `${FLATPAK_DEST}/share/licenses/${FLATPAK_ID}/LICENSE` and placed `command: throwbeam-gui` before `sdk-extensions` per Flathub manifest guidelines.
- **AppStream Metadata Hardening (`packaging/deb/com.throwbeam.ThrowBeam.metainfo.xml`):**
  - Pinned all 5 AppStream screenshot URLs to the immutable `v0.2.3` git tag instead of mutable `/main/`.
  - Added `<branding>` light (`#dbeafe`) and dark (`#1a2d50`) primary colors matching ThrowBeam's palette alongside `<requires>` minimum display length and `<supports>` pointing/keyboard input metadata.
- **Refreshed Release Assets & Metadata (`assets/`, `site/`, `packaging/`, `README.md`):**
  - Updated `social-preview.png` (`v0.2.3`), `throwbeam.com` links and cache-busters, manpages, and documentation for `v0.2.3`.

### Fixed
- **System Tray Signal Delivery & Async Runtime Dependencies (`Cargo.lock`, `packaging/flatpak/cargo-sources.json`):**
  - Updated `ksni` (`0.3.8 -> 0.3.9`) so D-Bus property reads no longer suppress pending top-bar tray update signals.
  - Updated `tokio` (`1.54.1 -> 1.54.2`) with task-harness and `LocalSet` panic-handling fixes.

## [0.2.2] - 2026-12-18

### Added
- **Start at Login in Background (`throwbeam-linux`, `throwbeam-gui`):**
  - Added `--background` / `--tray` startup mode with a bounded 60 s early-login `StatusNotifierWatcher` wait while keeping single-instance activation active (`$XDG_RUNTIME_DIR/throwbeam/gui.sock`), without auto-opening the Control Sheet during desktop login.
  - Added cross-packaging Linux autostart management supporting both native XDG desktop autostart (`~/.config/autostart/com.throwbeam.ThrowBeam.desktop`) and sandboxed Flatpak `org.freedesktop.portal.Background` via `ashpd`.
  - Added **Start at Login** controls in both the top-bar tray menu (checkmark toggle) and the Control Sheet expandable drawer, localized across all 8 built-in languages.

### Changed
- **Maximized Top-Bar Tray Icon & Tray Copy (`throwbeam-gui`):**
  - Enlarged the top-bar system tray icon to a 96% full-bleed ThrowBeam silhouette with bolder 16–24 px optical stroke weight, pure `#FFFFFF` idle silhouette, and `#FFFFFF` bezel with a glowing electric sky-cyan beam while casting.
  - Updated the tray refresh action label to `"Refresh Receivers"` across all 8 languages for continuity with TV and speaker discovery.
- **Per-Architecture Copyable Install Blocks (`site/`, `README.md`, `packaging/flatpak/README.md`, `.github/workflows/release.yml`):**
  - Split Intel/AMD (`amd64` / `x86_64`) and ARM64 (`arm64` / `aarch64`) install commands into separate copyable blocks across `throwbeam.com`, `README.md`, Flatpak documentation, and generated GitHub Release notes so copying an install block never runs both architectures.
- **Refreshed Release Assets & Metadata (`assets/`, `site/`, `packaging/`):**
  - Refreshed `diagnostics-drawer.png` (showing the `Start at Login` drawer toggle), `social-preview.png` (`v0.2.2`), website cache-busters, manpages, and AppStream metadata.

## [0.2.1] - 2026-12-18

### Changed
- **Unified Official ThrowBeam Iconography (`throwbeam-gui`):**
  - Unified the official ThrowBeam beam logo across the 64 px window icon, 16–48 px idle/active top-bar system tray icons, 20 px tray menu glyphs, and full-color Control Sheet idle/searching header.
- **Receiver Copy Continuity Across All 8 Languages (`throwbeam-gui`):**
  - Refined idle and searching receiver copy across all 8 languages (`4 receivers available`, `Searching for Receivers…`) to reflect mixed TV and audio-only speaker discovery.
- **Refreshed Release Assets & Metadata (`assets/`, `site/`, `packaging/`):**
  - Refreshed v0.2.1 app screenshots, `social-preview.png`, website cache-busters, and AppStream metadata.

## [0.2.0] - 2026-12-17

### Added
- **Closed-Loop Adaptive Bitrate (ABR) & Quality Presets (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added a pure `sans-I/O` AIMD adaptive bitrate controller (`AdaptiveBitrateController`) and `StreamQualityPreset` profiles (`Auto`, `1080p60`, `1080p30`, `720p60`) that respond to transport write-latency spikes, audio NACK/retransmit bursts, and link pressure with multiplicative step-down, smooth stability-window recovery, and cooldown/hysteresis guards.
  - Implemented live mid-stream `H264VideoEncoder::update_bitrate` across all active Linux encoders — VA-API (in-place rate-control/HRD misc parameter updates without tearing down `VAContextID` or SPS/IDR state), Cisco OpenH264 (`ENCODER_OPTION_BITRATE`), and runtime-loaded `libx264` (`x264_encoder_reconfig`).
  - Added `--quality <auto|1080p60|1080p30|720p60>` to `throwbeam-cli cast`, a Quality preset selector and live bitrate/adaptation badges in the Control Sheet & Stream Diagnostics drawer, and matching translations across all 8 built-in GUI languages.
- **Audio-Only AirPlay 2 Casting & Speaker Discovery (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added receiver capability classification distinguishing display-and-audio receivers from audio-only AirPlay 2 speakers (HomePod, HomePod mini, AirPlay 2 speakers) discovered via `_airplay._tcp` and `_raop._tcp` feature masks, retaining audio-capable speakers instead of filtering them out for lacking screen mirroring while keeping macOS receivers excluded.
  - Added audio-only AirPlay 2 session mode (`streamType = 96`) streaming realtime lossless ALAC with live volume control and clock synchronization while skipping `streamType = 110` video setup and `xdg-desktop-portal` ScreenCast capture.
  - Routed GUI and CLI Audio-Only capture through an isolated PipeWire virtual output sink (`ThrowBeam (<target>)`, `throwbeam_virtual_sink`, muting local laptop speakers while casting and restoring the previous default output on stop), added `--audio-only` to `throwbeam-cli cast`, added Audio-Only mode / speaker badges in the Control Sheet and tray, and wired non-RED `PT = 96` audio framing fallback for receivers that decline RFC 2198 redundancy.
- **NTP-Primary Timing with Automatic PTP/NTP Fallback & Third-Party TV Hardening (`throwbeam-core`, `throwbeam-gui`, `throwbeam-cli`):**
  - Retained pure-Rust (`#![forbid(unsafe_code)]`) unprivileged NTP as the primary timing protocol with automatic outbound-only PTP fallback (`TimingProtocolPreference::NtpWithPtpFallback`, plus per-device fallback caching and local-firewall UDP error hints), and added automatic NTP fallback (including implicit `200 OK` NTP downgrade re-setup) whenever a receiver lacks `SUPPORTS_PTP`, rejects PTP `SETUP`, or local PTP UDP ports `319`/`320` fail to bind or synchronize, with active clock-sync status (`NTP` / `PTP` / `NTP fallback`) surfaced in Stream Diagnostics.
  - Hardened feature-bitmask, TXT/`GET /info` binary-plist, RTSP (`SETUP`, `RECORD`, `SET_PARAMETER`), `10 s` Pair-Verify step floor, and transient/persistent HAP CoreUtils pairing tolerances for third-party AirPlay 2 TVs (Samsung, LG, Roku, Sony, and older Apple TVs), verified by a headless loopback receiver compatibility regression matrix (`core/tests/receiver_compat_matrix.rs`).
- **Upgraded `doctor` Diagnostics (`throwbeam-linux`, `throwbeam-cli`):**
  - Extended `throwbeam-cli doctor` (`--bundle` / `--json`) with non-destructive UDP `319`/`320` PTP vs. NTP timing-fallback checks, per-encoder dynamic bitrate readiness (VA-API, OpenH264, `libx264`), standalone PipeWire/PulseAudio audio-only and `_airplay._tcp`/`_raop._tcp` speaker discovery checks independent of Wayland ScreenCast, and privacy-redaction regression tests.
- **Protocol Specification Documentation (`docs/protocol-specs/`):**
  - Added [docs/protocol-specs/v0.2-adaptive-audio-timing.md](docs/protocol-specs/v0.2-adaptive-audio-timing.md) documenting audio-only AirPlay 2 sessions (`streamType = 96`), automatic NTP/PTP timing fallback with the third-party TV quirks matrix, and closed-loop ABR / encoder `update_bitrate` invariants, and cross-linked it from `airplay2-wire-spec.md` and `linux-capture-pipeline.md`.

### Changed
- **Packaging, Capture & CI Polish (`throwbeam-linux`, `packaging/`, `.github/workflows/`):**
  - Hardened Wayland ScreenCast portal and PipeWire video capture for `v0.2.0` quality presets.
  - Added `--socket=pulseaudio` to the Flatpak manifest for Control Sheet `pactl` volume control and `doctor` fallback, added `libx264-165 | libx264-164` to Debian `Suggests`, updated `throwbeam-cli(1)` and `throwbeam-gui(1)` manpages, and added tag-vs-`Cargo.toml` release guards and sandboxed Flatpak `doctor --json` smoke tests.
- **Dependencies & CI Maintenance:**
  - Updated Rust dependencies (`serde` / `serde_core` / `serde_derive` `1.0.229 -> 1.0.230`, synced with Flatpak offline `packaging/flatpak/cargo-sources.json`) and GitHub Actions workflow pins (`actions/checkout@v7`, `actions/upload-artifact@v7`, `actions/download-artifact@v8`, `actions/upload-pages-artifact@v5` with `include-hidden-files: true`, `actions/deploy-pages@v5`).
- **Website & README Demo Loop (`throwbeam.com`, `README.md`):**
  - Replaced the `<video>` demo embed with a 720p30 animated AVIF (`site/assets/demo-hd.avif`) with animated WebP fallback (`assets/demo.webp`) for universal autoplay on `throwbeam.com` and embedded the animated WebP demo directly in `README.md`.
- **Documentation, Packaging Metadata & Code Consolidation:**
  - Folded workspace architecture guidelines from `AGENTS.md` into `CONTRIBUTING.md`, renamed `docs/protocol-specs/m3-linux-capture-pipeline.md` to `docs/protocol-specs/linux-capture-pipeline.md` with v0.1.1 `libx264` fallback documentation, tightened public copy and consumer packaging descriptions, and added non-GPL `throwbeam-linux --no-default-features` checks to CI.
  - Deduplicated shared timing-protocol parsing and handshake timeout constants in `throwbeam-core` and cleaned up internal Rust docstrings and test-only items.

### Fixed
- **Audio-Only Playout Lead & Apple TV RTCP `0xD5` NACK Recovery (`throwbeam-core`, `throwbeam-cli`):**
  - Parsed receiver `arrivalToRenderLatencyMs` from Phase 2 Audio `SETUP` responses and sized audio playout lead dynamically (`max(300 ms, render_ms + 200 ms)` for Audio-Only and `max(100 ms, render_ms + 70 ms)` for Video+Audio, clamped `<= 750 ms`), fixing silent Audio-Only playback caused by Apple TV's `108 ms` non-screen render pipeline dropping `100 ms`-lead packets as late.
  - Fixed Apple RTCP `0xD5` Retransmit Request offset parsing (`[0x80, 0xD5, 0x00, 0x01, seq_hi, seq_lo, cnt_hi, cnt_lo]`) while preserving compatibility with compact synthetic fixtures.
- **Audio-Only Send Deadline Busy-Spin Guard (`throwbeam-gui`, `throwbeam-linux`):**
  - Fixed an Audio-Only send-deadline busy-spin guard edge case and serialized live PipeWire integration tests.

### Security
- **Hostile-LAN Protocol, Parser & Cryptographic Hardening (`throwbeam-core`):**
  - Removed silent plaintext video downgrade from automatic cipher probing (probes encrypted modes only unless `MirrorCipherMode::Unencrypted` is explicitly selected) and enforced unconditional encrypted `EventTcp` channel setup.
  - Added strict UDP peer-IP verification and bounded retransmit/response rate limits (`MAX_NACK_RETRANSMITS_PER_DATAGRAM = 32`, `MAX_NACK_RETRANSMITS_PER_SEC = 256`, `MAX_NTP_RESPONSES_PER_SEC = 32`, `MAX_NTP_OUT_QUEUE = 64`) on audio control and timing sockets.
  - Hardened `bplist00`, mDNS/DNS, Direct-IP HTTP, and `HttpByteDecoder` parsers with strict header, body, buffer, and recursion caps against hostile-LAN DoS/OOM attacks.
  - Added `zeroize` scrubbing across HAP, SRP, Pair-Verify, and stream key material and enforced X25519 `was_contributory()` checks to reject low-order server public keys during Pair-Verify.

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

[Unreleased]: https://github.com/juracm/throwbeam/compare/v0.2.3...HEAD
[0.2.3]: https://github.com/juracm/throwbeam/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/juracm/throwbeam/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/juracm/throwbeam/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/juracm/throwbeam/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/juracm/throwbeam/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/juracm/throwbeam/releases/tag/v0.1.0
