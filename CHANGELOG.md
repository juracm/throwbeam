# Changelog

All notable changes to **ThrowBeam** (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-25

### Security
- **Constant-Time, Zeroizing SRP-6a & Key Scrubbing (`throwbeam-core`):**
  - Replaced `num-bigint` with `crypto-bigint 0.7.12` (`U3072` Montgomery arithmetic + constant-time `pow_bounded_exp` + built-in `Zeroize`, resolving `RUSTSEC-2026-0387` and eliminating variable-time modular exponentiation and non-zeroized heap digits).
  - Replaced the manual proof-comparison loop in `SrpClient::verify_server_proof` with `subtle::ConstantTimeEq`, scrubbed ephemeral stack copies (`a_rem`, `m2_digest`, `session_k`, `m2`), and added `Drop` zeroization to `AudioFramer` (`red_history` + `RetransmitRingBuffer`) alongside key-array scrubbing in `VideoChannelMachine` / `VideoSender`.
- **Active LAN MITM Protection & Verified-Pairing Mode (`throwbeam-core`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added explicit `SessionAuthMode` tracking (`VerifiedEd25519` vs. `TransientPin3939`) surfaced in Stream Diagnostics (with subtle `Unverified` indicator) and CLI session status output.
  - Added **Require Verified Pairing** (persisted in `settings.json`, plus `--require-paired` in `throwbeam-cli cast` and `test-pattern`) to block silent fallback to unauthenticated transient PIN `3939` on untrusted Wi-Fi.
  - Hard-blocked silent downgrade to transient `3939` whenever a stored `CredentialVault` identity fails `Pair-Verify`, surfacing an explicit `IdentityVerificationMismatch` warning and **Forget Receiver** / `throwbeam-cli unpair <target|device-id>` revocation flow.
- **Process, Local Storage, IPC & Subprocess Hardening (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added `harden_process_runtime()` (`setrlimit(RLIMIT_CORE, 0)` while keeping `/proc/<pid>/root` readable for `xdg-desktop-portal` `ScreenCast`/`Inhibit`/`Background` portals, opt-out via `THROWBEAM_ALLOW_COREDUMP=1`) at startup of `throwbeam-gui` and `throwbeam-cli` so pairing keys and desktop video buffers never land in core dumps.
  - Hardened `CredentialVault` (removed unsafe CWD `.throwbeam-credentials.json` fallback via `default_path_checked()`, capped reads at `<= 256 KiB`, wrapped raw JSON in `Zeroizing<String>`, rejected symlinks/`O_NOFOLLOW`, warned & tightened loose Unix modes to `0600`, added `remove_device()`).
  - Upgraded `PortalRestoreTokenStore` to `O_EXCL` (`create_new(true)`) + `getrandom` 8-byte hex nonce atomic writes, `0700` parent directory enforcement, symlink/`O_NOFOLLOW` rejection, `<= 16 KiB` read cap, and `Zeroizing` buffers.
  - Hardened single-instance `gui.sock` (rejected non-absolute `XDG_RUNTIME_DIR`, enforced non-symlink `0700` parent directory before `bind`, and required `symlink_metadata()?.file_type().is_socket()` before unlinking stale entries) and resolved `wpctl`/`pactl` via trusted `/usr/bin` and `/bin` paths (`resolve_trusted_system_binary`).
- **Hostile-LAN & Privacy Defenses (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Centralized untrusted device-name sanitization (`sanitize_device_name` / `sanitize_untrusted_text`) on both mDNS and `GET /info` paths, stripping ANSI/C0/C1 control codes and Unicode BiDi overrides/isolates and capping length to `<= 128` characters.
  - Added Direct-IP SSRF & non-LAN classification (`DirectIpScope`): unconditionally rejects cloud metadata (`169.254.169.254`, `::ffff:169.254.169.254`, `fd00:ec2::254`), unspecified, multicast, and broadcast addresses, and requires explicit user confirmation (**Allow non-LAN IP** toggle in GUI / `--allow-non-lan` in CLI) before probing or streaming to public routable IPs.
  - Added **Lock-Screen Privacy Guard** (`org.freedesktop.portal.Inhibit` `ScreenLockMonitor`, enabled by default, opt-out via GUI toggle or `--allow-cast-while-locked`) that immediately stops video casting on screen lock or session end while leaving Audio-Only playback uninterrupted.
  - Hardened MPRIS artwork handling with a strict zero-SSRF sanitizer blocking `http://`, `https://`, `data:`, non-local paths, traversal, symlinks, `/proc`/`/sys`/`/dev`, `> 2 MiB` files, and `> 1024×1024` decompression bombs before re-encoding to `<= 512×512` metadata-stripped PNG.
- **Supply-Chain Assurance, Miri, Fuzzing, CodeQL & OpenSSF Scorecard (`.github/`, `fuzz/`, `scripts/`, `SECURITY.md`):**
  - Pinned all 13 GitHub Actions across all 6 workflows to verified 40-char commit SHAs with top-level `permissions: {}`, least-privilege per-job permissions, and `persist-credentials: false`.
  - Added a `miri` CI job (`cargo +nightly miri test -p throwbeam-core ringbuf --locked`), a standalone workspace-isolated `fuzz/` `cargo-fuzz` suite (`bplist`, `tlv8`, `http`, `mdns`, `ntp`, `ptp`, `dmap`), deterministic `core/tests/hostile_lan_corpus.rs` regression tests, Rust CodeQL (`.github/workflows/codeql.yml`), and OpenSSF Scorecard SARIF analysis (`.github/workflows/scorecard.yml`).
  - Added deterministic `SOURCE_DATE_EPOCH` and last-match-wins `--remap-path-prefix` path scrubbing in `scripts/build-deb.sh` and `scripts/build-rpm.sh` (preserving PIE, Full RELRO, and NX `GNU_STACK`).
  - Added deterministic CycloneDX 1.6 SBOM generation (`throwbeam_<version>_sbom.cdx.json`) from `Cargo.lock` plus signed Sigstore OIDC **SLSA Build Provenance** (`actions/attest-build-provenance`) and SBOM (`actions/attest`) attestations on every tagged release, documented in [SECURITY.md](SECURITY.md) and release notes.

### Added
- **MPRIS "Now Playing" Metadata, Progress & Cover Art (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added pure-Rust `#![forbid(unsafe_code)]` DMAP/DAAP encoder/decoder (`core/src/airplay2/dmap.rs`), non-blocking encrypted RTSP `SET_PARAMETER` helpers (`application/x-dmap-tagged`, `image/png`, `image/jpeg`, `text/parameters` progress), and `DemoLoopbackReceiver` metadata/artwork/progress verification.
  - Added async `zbus` MPRIS2 watcher (`linux/src/mpris.rs`, 250 ms skip debounce, `Playing` priority over `Paused`), compact Audio-Only **Now Playing** display (`Artist — Title`) and **Share Now Playing** toggle in GUI (all 8 languages), `--no-metadata` in `throwbeam-cli cast`, and `--talk-name=org.mpris.MediaPlayer2.*` in the Flatpak manifest (0-error `flatpak-builder-lint`).
- **Idle-Sleep Inhibit, Persistent User Settings & Expanded `doctor` (`throwbeam-linux`, `throwbeam-cli`, `throwbeam-gui`):**
  - Added `SessionInhibitGuard` (`org.freedesktop.portal.Inhibit`, `IDLE | SUSPEND`, zero extra Flatpak permissions) to keep the desktop awake while video casting and release immediately on stop.
  - Added atomic `0600` `$XDG_CONFIG_HOME/throwbeam/settings.json` persistence (`linux/src/settings.rs`, `#![forbid(unsafe_code)]`) storing default quality preset, UI language, **Require Verified Pairing**, **Stop Mirror on Screen Lock**, **Keep Awake While Casting**, and **Share Now Playing** (compact drawer toggles across all 8 languages).
  - Extended `throwbeam-cli doctor` (`--json` / `--bundle`) with NVENC availability/API version, `Inhibit` portal availability, MPRIS watcher readiness, and process/vault security posture (`RLIMIT_CORE=0`, `xdg-desktop-portal` compatibility, `0600` permissions) with regression tests ensuring zero MPRIS track titles, `file://` URIs, or secrets leak.
- **Experimental NVIDIA NVENC Hardware H.264 Encoder (`throwbeam-linux`, `throwbeam-cli`):**
  - Replaced `NvencStubEncoder` with runtime `dlopen("libcuda.so.1")` + `dlopen("libnvidia-encode.so.1")` (`RTLD_NOW | RTLD_LOCAL`) targeting the NVENC API 12.0 LP64 baseline for binary backward compatibility across NVIDIA Linux drivers 550–580+, supporting pitch-validated BGRA/NV12 upload, Annex-B → AVCC extraction, `repeat_last_frame()`, live ABR `nvEncReconfigureEncoder`, RAII cleanup, automatic cascade (`VA-API -> NVENC -> OpenH264 -> libx264`), `--encoder nvenc`, and mock-vtable + SDK 12.0 ABI unit tests.
- **Native `.rpm` Packaging & Arch AUR Automation (`packaging/rpm/`, `scripts/`, `.github/workflows/release.yml`):**
  - Added `packaging/rpm/throwbeam.spec`, `scripts/build-rpm.sh`, and dual-architecture `build-fedora-rpm` (`x86_64` & `aarch64` in `fedora:44` container with `rpmlint` gate + live `dnf install` / `--version` / `doctor --json` / `--demo-sink` smoke tests) with Fedora/RHEL/openSUSE boolean runtime dependencies.
  - Added deterministic Arch AUR `throwbeam-bin` generator (`scripts/gen-aur-pkgbuild.sh`) emitting `PKGBUILD` + `.SRCINFO` from release `SHA256SUMS.txt`.

### Changed
- **Refreshed `v0.3.0` Release Assets, Website & Documentation (`assets/`, `site/`, `packaging/`, `README.md`):**
  - Refreshed Control Sheet screenshots, `social-preview.png` (`v0.3.0`), `throwbeam.com` (adding native `.rpm` install cards, SLSA provenance verification instructions, and `?v=0.3.0` cache-busters), manpages (`throwbeam-cli(1)`, `throwbeam-gui(1)`), and AppStream metadata (`v0.3.0` tag-pinned screenshots).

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

[Unreleased]: https://github.com/juracm/throwbeam/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/juracm/throwbeam/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/juracm/throwbeam/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/juracm/throwbeam/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/juracm/throwbeam/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/juracm/throwbeam/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/juracm/throwbeam/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/juracm/throwbeam/releases/tag/v0.1.0
