# ThrowBeam

[![Website: throwbeam.com](https://img.shields.io/badge/website-throwbeam.com-0A84FF.svg)](https://throwbeam.com)
[![CI](https://github.com/juracm/throwbeam/actions/workflows/ci.yml/badge.svg)](https://github.com/juracm/throwbeam/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![MSRV: Rust 1.89+](https://img.shields.io/badge/MSRV-Rust%201.89%2B-orange.svg)](#1-install-rust-189-via-rustup)

**[ThrowBeam](https://throwbeam.com)** is a pure open-source (`GPL-3.0-or-later`) Linux-to-AirPlay 2 wireless display engine written in Rust. It pairs a deterministic, socketless **`sans-I/O` AirPlay 2 protocol core** (`throwbeam-core`) with a **zero-copy Wayland/PipeWire + VA-API capture pipeline** (`throwbeam-linux`), a full-featured CLI (`throwbeam-cli`), and a **0 MB VRAM pure-Rust top-bar tray + ThrowBeam Control Sheet** (`throwbeam-gui`).

Project website: **[throwbeam.com](https://throwbeam.com)**

---

## Interface Preview

| Active Streaming Control Sheet | Idle Discovery Control Sheet |
| :---: | :---: |
| ![ThrowBeam Control Sheet actively mirroring at 1080p60 with live PipeWire volume control, capture-mode switcher, and receiver selection](assets/screenshots/control-sheet-streaming.png) | ![ThrowBeam Control Sheet in idle state listing discovered wireless displays, speakers, and Direct-IP receivers](assets/screenshots/control-sheet-idle.png) |
| **Expandable Stream Diagnostics Drawer** | **On-Screen 4-Digit PIN Pairing Modal** |
| ![ThrowBeam Stream Diagnostics drawer displaying DMA-BUF VA-API pipeline, encode latency, PTP clock lock, ChaCha20 cipher, and lossless audio telemetry](assets/screenshots/diagnostics-drawer.png) | ![ThrowBeam interactive 4-digit on-screen PIN entry modal for HomeKit HAP receiver pairing](assets/screenshots/pin-modal.png) |

---

## Architecture

```mermaid
flowchart LR
    subgraph Linux["throwbeam-linux (Wayland / PipeWire / VA-API)"]
        Portal["ashpd 0.14 ScreenCast Portal<br/>(Monitor / Virtual restore_token; Window PersistMode::DoNot)"]
        PWV["PipeWire 0.10 Video<br/>(Non-Blocking StreamRc DMA-BUF + F_DUPFD_CLOEXEC)"]
        PWA["PipeWire 0.10 Audio<br/>(48 kHz F32LE -> S16LE via throwbeam_virtual_sink,<br/>0 dB Default + 44.1 kHz Fallback + Leak Guard)"]
        Enc["Runtime-Loaded H.264 Encoder<br/>(VA-API EncSliceLP + VPP + BRC / Cisco OpenH264)"]
    end

    subgraph Core["throwbeam-core (Strict sans-I/O Core)"]
        Ring["Lock-Free SPSC Ring Buffers<br/>(FramePoolRingBuffer<16> 2 MiB slots / ZeroCopyRingBuffer<64>)"]
        SM["AirPlay2Session State Machine<br/>(HAP Pair-Setup/Verify, ChaCha20 RTSP,<br/>Unprivileged NTP 0xD2/0xD3/0xD4 Primary + PTP 0xD7 Fallback,<br/>streamType 110 & 96)"]
        Driver["TokioAirPlay2Client<br/>(WMM QoS: AC_VI 0x88 / AC_VO 0xB8)"]
        Demo["DemoLoopbackReceiver<br/>(In-Process Localhost AirPlay 2 Sink)"]
    end

    subgraph UI["Frontends"]
        CLI["throwbeam-cli<br/>(discover / pair / test-pattern / cast / audio-targets / doctor)"]
        GUI["throwbeam-gui<br/>(ksni Tray + iced 0.14 tiny-skia Control Sheet)"]
    end

    Portal --> PWV --> Enc --> Ring
    PWA --> Ring
    Ring --> Driver --> SM
    SM --> Driver
    Driver -. "LAN AirPlay 2 (tvOS 27.2)" .-> TV["Compatible AirPlay 2 Receiver"]
    Driver -. "--demo-sink (127.0.0.1)" .-> Demo
    CLI --> Driver
    GUI --> Driver
```

### Key Capabilities

- **Unprivileged `"NTP"` Primary Timing + Automatic `"PTP"` Fallback:** Negotiates `"timingProtocol": "NTP"` first over an unprivileged `TimingUdp` socket (Phase 1 `timingPort` UDP conntrack hole-punch + `0xD2 -> 0xD3` timing responder + `0xD4` `TimeAnnounce`, zero privileged `:319`/`:320` ports) and automatically falls back to outbound-only `"PTP"` (`0xD7` `TimeAnnounce` + staggered `OPTIONS *` clock discipline probes) if a receiver rejects `"NTP"` or if inbound UDP timing probes stall behind a strict firewall (`3.5 s`). Override with `THROWBEAM_TIMING_PROTOCOL=auto|ntp|ptp|ntp-only|ptp-only`.
- **UFW-Safe Discovery:** Combines shared `0.0.0.0:5353` (`SO_REUSEADDR`) multi-interface `QM` IPv4 mDNS with a concurrent Linux `org.freedesktop.Avahi` D-Bus fast path, automatically excludes unsupported macOS receiver hosts, and provides instant unicast `--direct-ip` Travel Mode (`GET /info`).
- **Bit-Exact `48 kHz` Audio & Virtual Output Sink:** Captures native `48 kHz F32LE -> S16LE` with `0 dB` unity passthrough by default (opt-in `--tv-boost` for `+4.5 dB` soft-knee makeup gain) via an ephemeral `throwbeam_virtual_sink`, with automatic `44.1 kHz` fallback and per-app isolation guarded by `node.dont-reconnect = "true"`.
- **Zero-Copy Non-Blocking Video Pipeline:** Negotiates Wayland PipeWire `DMA-BUF` frames with non-blocking `StreamRc` async buffer return (synchronized via `vaSyncSurface`), VA-API VPP even-dimension letterboxing, hardware BRC (`CBR -> VBR -> CQP`), `2 MiB` lock-free video ring slots, and `10 Hz` (`100 ms`) static-screen keepalive refreshes.

### Workspace Layout

| Crate | Path | Responsibility |
| --- | --- | --- |
| **`throwbeam-core`** | `core/` | Pure `sans-I/O` AirPlay 2 protocol engine (`handle_input` / `poll_output` / `poll_timeout` / `handle_timeout`), `TokioAirPlay2Client` (`runtime-tokio`), shared `0.0.0.0:5353` IPv4 mDNS discovery, lock-free SPSC ring buffers, and in-process `DemoLoopbackReceiver`. |
| **`throwbeam-linux`** | `linux/` | `ashpd 0.14` Wayland ScreenCast portal (per-mode `portal_restore_token_{monitor,virtual}`; `PersistMode::DoNot` for `SingleWindow`), Linux `org.freedesktop.Avahi` D-Bus IPv4 fast-path discovery, non-blocking PipeWire `0.10` `DMA-BUF` video + `48 kHz` virtual-sink / per-app audio capture, runtime-loaded VA-API (`EncSliceLP` + VPP + BRC) & Cisco `libopenh264`, `/proc/net/wireless` initial resolution selection, and privacy-redacted `doctor` collector. |
| **`throwbeam-cli`** | `cli/` | CLI for mDNS/Avahi/Direct-IP discovery, HomeKit HAP pairing, synthetic test-pattern streaming, zero-copy screen/window/virtual-display casting (`AirPlay2Session` + `TokioAirPlay2Client`), PipeWire audio target listing, and `doctor --bundle`. |
| **`throwbeam-gui`** | `gui/` | Pure-Rust two-tier Linux desktop UI (`ksni 0.3.7` top-bar tray + `iced 0.14` `iced::daemon` with `tiny-skia` software renderer, ThrowBeam Control Sheet, live capture-mode hot-swap, PipeWire volume slider, Connect by IP modal, expandable Stream Diagnostics drawer, and automatic fallback window when `StatusNotifierWatcher` is absent). |

---

## Hardware-Verified Performance (Ubuntu Wayland / Intel Gen Graphics → `AppleTV11,1` / `tvOS 27.2`)

Measured live on Ubuntu Wayland (`Intel Gen Graphics /dev/dri/renderD128`, `Intel iHD` VA-API driver, `libpipewire 1.6.x`) streaming `1080p60` over Wi-Fi to an Apple TV 4K (`AppleTV11,1`, `tvOS 27.2`):

| Scenario | Pipeline Path | Resolution | Avg Encode Latency | Audio Cadence | Stability |
| --- | --- | --- | --- | --- | --- |
| **Monitor Mirror** | `DMA-BUF → Intel iHD VA-API EncSliceLP` | `1920x1080` | **~7.6 ms** | Native `48 kHz` (`0 dB` default) / `44.1 kHz` fallback | `100%` `/feedback` bplist 200 OK, clean Dual `TEARDOWN` |
| **Single Window + Per-App Audio** | `DMA-BUF → Intel iHD VA-API EncSliceLP` | `1920x1080` | **~6.0 ms** | Zero-resample `48 kHz` (`136.4 pkt/s`) or `44.1 kHz` (`125.3 pkt/s`), `0` NACKs | `10 Hz` (`100 ms`) static-screen keepalive default, `0` ring overruns |
| **Virtual Extended Display** | `DMA-BUF → Intel iHD VA-API EncSliceLP` | `1920x1080@60` | **~6.5 ms** | System Mix (`throwbeam_virtual_sink`) | Unprivileged `NTP` (`0xD2/0xD3/0xD4`) clock lock, `<= 2.0 s` wall-clock IDR |
| **Software Fallback (`--encoder openh264`)** | `MemFd → Cisco libopenh264.so.8` | `1920x1080` | Software CPU encode | Optional / Muted (`none`) | Reuses per-mode `restore_token`, `0` overruns |

---

## Quickstart

### Install Ubuntu `.deb` Package (Recommended — Ubuntu 24.04 LTS–26.10)

Download `throwbeam_0.1.0_amd64.deb` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/juracm/throwbeam/releases), verify the checksum, and install the unified package (shipping both `throwbeam-gui` and `throwbeam-cli`, desktop entry, scalable icon, AppStream metadata, and manpages):

```bash
sha256sum -c SHA256SUMS.txt
sudo apt install ./throwbeam_0.1.0_amd64.deb
```

- **Ubuntu Compatibility:** Built on Ubuntu 24.04 LTS (`ubuntu-24.04`) and compatible across **Ubuntu 24.04 LTS through 26.10** (supports both `libpipewire-0.3-0t64` and `libpipewire-0.3-0`).
- **GNOME Top-Bar Tray Icon:** Top-bar tray support uses `gnome-shell-extension-appindicator` on Ubuntu 24.04 LTS (or `gnome-shell-ubuntu-extensions` on newer Ubuntu releases). Without an AppIndicator extension, launching `throwbeam-gui` opens the Control Sheet window directly.
- **Building the `.deb` Locally:** From a source checkout, run `./scripts/build-deb.sh` to build `target/debian/throwbeam_<version>_<arch>.deb` and `target/debian/SHA256SUMS.txt`.

### Build from Source

#### 1. Install Rust `>= 1.89` via `rustup`

ThrowBeam requires **Rust `1.89` or newer** (enforced via `rust-version = "1.89"`). Distribution `apt` packages such as Ubuntu 24.04's `rustc` are too old — install via [`rustup`](https://rustup.rs/):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update stable
```

#### 2. Install Linux Build & Runtime Dependencies

##### Ubuntu / Debian

```bash
# Build dependencies (C/bindgen headers for PipeWire, Wayland, and xkbcommon)
sudo apt-get update && sudo apt-get install -y \
  build-essential clang libclang-dev pkg-config \
  libpipewire-0.3-dev libspa-0.2-dev libwayland-dev libxkbcommon-dev

# Runtime dependencies (hardware VA-API, OpenH264 fallback, discovery, portals, volume control)
sudo apt-get install -y \
  libva2 libva-drm2 intel-media-va-driver mesa-va-drivers \
  avahi-daemon xdg-desktop-portal wireplumber pulseaudio-utils
# Also install your compositor's portal backend (e.g. xdg-desktop-portal-gnome, -kde, or -wlr),
# optional Cisco OpenH264 >= 2.6 software fallback (libopenh264-8), and optionally
# gnome-shell-extension-appindicator (or gnome-shell-ubuntu-extensions on newer Ubuntu)
# for top-bar tray icon support on GNOME.
```

##### Fedora

```bash
# Build dependencies
sudo dnf install -y \
  gcc clang clang-devel pkgconf-pkg-config \
  pipewire-devel wayland-devel libxkbcommon-devel

# Runtime dependencies
sudo dnf install -y \
  libva intel-media-driver mesa-va-drivers openh264 \
  avahi xdg-desktop-portal wireplumber pulseaudio-utils
```

##### Arch Linux

```bash
# Build dependencies
sudo pacman -S --needed \
  base-devel clang pkgconf pipewire wayland libxkbcommon

# Runtime dependencies
sudo pacman -S --needed \
  libva intel-media-driver libva-mesa-driver openh264 \
  avahi xdg-desktop-portal wireplumber libpulse
```

*(Note: VA-API and OpenH264 are loaded dynamically via `dlopen` at runtime — `libva-dev` / `libdrm-dev` are not required to compile. If building inside a Snap-confined IDE terminal, source the environment helper first: `source scripts/dev-env.sh`.)*

#### 3. Clone & Install Binaries & Desktop Launcher

Clone the repository and install `throwbeam-cli` and `throwbeam-gui` into `~/.cargo/bin`:

```bash
git clone https://github.com/juracm/throwbeam.git
cd throwbeam
cargo install --path cli --locked
cargo install --path gui --locked
```

Install the Wayland desktop entry (updating `Exec` to point at `$HOME/.cargo/bin/throwbeam-gui`) and scalable SVG icon so compositors match `application_id = "com.throwbeam.ThrowBeam"` with the ThrowBeam dock/app-grid icon:

```bash
install -Dm644 assets/com.throwbeam.ThrowBeam.desktop \
  ~/.local/share/applications/com.throwbeam.ThrowBeam.desktop
sed -i "s|^Exec=/usr/bin/throwbeam-gui|Exec=$HOME/.cargo/bin/throwbeam-gui|" \
  ~/.local/share/applications/com.throwbeam.ThrowBeam.desktop
install -Dm644 assets/com.throwbeam.ThrowBeam.svg \
  ~/.local/share/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg
```

### Try It Without Receiver Hardware (`--demo-sink`)

ThrowBeam includes an in-process localhost AirPlay 2 receiver (`DemoLoopbackReceiver`) that executes real HomeKit HAP `Pair-Verify` (`V1`–`V4`), HAP-encrypted RTSP Phases 1–3, unprivileged NTP `0xD2 -> 0xD3` probe / `0xD4` (and `PTP 0xD7`) timing, `HapDataStreamChaCha` video decryption, ALAC/LPCM + RED UDP audio reception, `/feedback` heartbeats, and Dual `TEARDOWN` on `127.0.0.1`:

```bash
# Full Wayland + PipeWire + VA-API + AirPlay 2 loopback test (10 seconds)
cargo run --release -p throwbeam-cli -- cast --demo-sink --monitor --duration-secs 10

# Pure throwbeam-core synthetic test pattern into DemoLoopbackReceiver (no Wayland required)
cargo run -p throwbeam-core --features runtime-tokio --example cast_test_pattern -- --demo-sink --duration-secs 3
```

### CLI Usage (`throwbeam-cli`)

`throwbeam-cli` provides six subcommands: `discover`, `pair`, `test-pattern`, `cast`, `audio-targets`, and `doctor`.

```bash
# Discover compatible receivers via concurrent Avahi D-Bus + shared :5353 mDNS
# (automatically excludes unsupported macOS receivers)
throwbeam-cli discover [--timeout-ms 2500] [--json]

# Inspect a receiver over unicast Direct-IP Travel Mode or decode a 64-bit features mask
throwbeam-cli discover --direct-ip 192.0.2.50:7000
throwbeam-cli discover --features 0x4A7FDFD5,0x3C177FDE

# Pair once via HomeKit HAP SRP-6a (M1-M6) and persist Ed25519 credentials
throwbeam-cli pair --target 192.0.2.50:7000 [--pin 1234 | --transient] [--cred-file PATH]

# Stream a synthetic H.264 + lossless tone test pattern (no Wayland capture required)
throwbeam-cli test-pattern --target 192.0.2.50:7000 \
  [--duration-secs 10] [--fps 15] [--width 320] [--height 192] \
  [--pattern color-bars|gray] [--audio tone|none] [--tv-boost]

# List active PipeWire playback apps for isolated per-app audio capture
throwbeam-cli audio-targets

# Cast primary monitor (auto-reuses per-mode portal_restore_token_monitor)
throwbeam-cli cast --target 192.0.2.50:7000 --monitor

# Cast a Wayland virtual extended second display (auto-reuses portal_restore_token_virtual)
throwbeam-cli cast --target 192.0.2.50:7000 --virtual 1920x1080@60

# Cast a single window (always interactive via PersistMode::DoNot) with isolated per-app audio
throwbeam-cli cast --target 192.0.2.50:7000 --window --audio-app firefox

# Additional cast flags
throwbeam-cli cast --target 192.0.2.50:7000 --monitor \
  --fps 60 --encoder auto \
  --duration-secs 30 --no-restore-token --tv-boost \
  [--pin 1234 | --transient] [--cred-file PATH]

# Override clock synchronization protocol if needed (default: auto / ntp-with-ptp-fallback)
THROWBEAM_TIMING_PROTOCOL=ptp throwbeam-cli cast --target 192.0.2.50:7000 --monitor
```

*(Note: All network-facing `throwbeam-cli` subcommands (`discover`, `pair`, `test-pattern`, `cast`) and `throwbeam-gui` drive `AirPlay2Session` + `TokioAirPlay2Client` exclusively.)*

### Desktop Tray & Control Sheet (`throwbeam-gui`)

```bash
# Windowless top-bar tray daemon (automatically opens the Control Sheet if StatusNotifierWatcher is absent)
throwbeam-gui

# Open the ThrowBeam Control Sheet immediately on launch (--controls is an alias for --inspector)
throwbeam-gui --inspector
throwbeam-gui --controls
```

- **Zero Idle Overhead:** When the Control Sheet is closed, `throwbeam-gui` runs windowless in the Ubuntu/KDE top bar with **0 MB VRAM** (`tiny-skia` software renderer) and **0 timer ticks/sec**.
- **ThrowBeam Control Sheet:**
  - Live receiver list backed by concurrent Avahi D-Bus + shared `:5353` mDNS discovery, plus a **Connect by IP…** modal and on-screen 4-digit PIN entry modal.
  - **Live capture-mode hot-swap** (`Mirror Display`, `Share Window`, `Virtual Display`) without tearing down the AirPlay 2 session, plus automatic **fallback to Mirror Display** if a shared window is closed mid-stream.
  - **Integrated PipeWire volume slider & mute toggle** targeting `throwbeam_virtual_sink` via `wpctl` / `pactl` while streaming (and the host default output sink when idle).
  - **Expandable Stream Diagnostics drawer** (4 Hz `EngineTelemetry`: `DMA-BUF → VA-API` vs `MemFd → OpenH264`, encode latency, `NTP` / `PTP` clock mode, audio format & sample rate, cipher & transport counters, Wi-Fi RSSI, and one-click **Copy Doctor Bundle**).

### Collect a Privacy-Redacted Diagnostic Bundle

```bash
throwbeam-cli doctor --bundle
throwbeam-cli doctor --json
```

Automatically scrubs `$USER`, `$HOME`, system hostname, Wi-Fi SSIDs/BSSIDs, MAC addresses, private IPv4 LAN IPs, IPv6 link-local/ULA (`fe80::*`, `fd00::/8`), `.local` mDNS hostnames, AirPlay `deviceID`/`pi`/`psi` identifiers, `portal_restore_token*`, and Ed25519 keys.

---

## Troubleshooting

- **Wayland vs. X11:** Screen capture requires a Wayland session with `xdg-desktop-portal` (`ScreenCast` v4+) and PipeWire. X11-only sessions are not supported for desktop capture (pure protocol examples and `test-pattern` work without Wayland).
- **Linux Firewalls (UFW / Default-Deny Inbound):**
  - **Discovery:** Works out of the box under default-deny firewalls via ThrowBeam's concurrent shared `:5353` `QM` IPv4 mDNS listener and `avahi-daemon` system D-Bus fast path (`sudo systemctl enable --now avahi-daemon`). If running without Avahi on a strict firewall, allow UDP `5353` (`sudo ufw allow 5353/udp`) or connect directly via `--direct-ip <receiver-ip>:7000`.
  - **Streaming & Clock Sync:** In default `"NTP"` timing mode, ThrowBeam sends an outbound `0xD2` UDP packet from its bound `TimingUdp` socket to the receiver's advertised `timingPort` to punch a Linux `nf_conntrack` pinhole. If inbound UDP timing probes still stall behind a default-deny firewall, ThrowBeam automatically falls back to **100% outbound-only `"PTP"` mode after `3.5 s`** — or you can force outbound-only PTP immediately with `THROWBEAM_TIMING_PROTOCOL=ptp`.
  - **Optional Pure-NTP UFW Rule:** If you want pure `"NTP"` timing mode behind strict UFW without triggering the `3.5 s` PTP fallback, allow inbound UDP from your receiver's IP:
    ```bash
    sudo ufw allow in from <receiver-ip> proto udp
    ```
- **VA-API `/dev/dri/renderD128` Permissions:** Ensure your user belongs to the `render` (and `video`) groups (`sudo usermod -aG render,video "$USER"`, then re-login) and that `intel-media-va-driver` or `mesa-va-drivers` is installed. Run `throwbeam-cli doctor` to verify detected encoder backends.
- **Snap-Confined Terminals:** Snap sandboxes can hide host `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, and system `pkg-config` paths. Run `source scripts/dev-env.sh` (or `./scripts/dev-env.sh <command>`) before building or launching.
- **GNOME Top-Bar Tray Icon:** Vanilla GNOME requires the `AppIndicator and KStatusNotifierItem Support` extension (`gnome-shell-extension-appindicator`, or `gnome-shell-ubuntu-extensions` on newer Ubuntu releases) for top-bar tray icons. Without it, `throwbeam-gui` automatically opens the Control Sheet window directly on launch.

---

## Clean-Room Protocol Specifications & Benchmarks

- AirPlay 2 Wire Protocol Spec: [docs/protocol-specs/airplay2-wire-spec.md](docs/protocol-specs/airplay2-wire-spec.md)
- Linux Capture & VA-API Pipeline Spec: [docs/protocol-specs/m3-linux-capture-pipeline.md](docs/protocol-specs/m3-linux-capture-pipeline.md)
- Run `criterion` protocol & ring-buffer benchmarks:
  ```bash
  cargo bench -p throwbeam-core
  ```

---

## Non-Goals & Support Policy

ThrowBeam is intentionally scoped as a focused open-source Linux systems project. The following are explicit **non-goals**:

- **Linux Wayland/PipeWire Only:** No Windows (`WGC`), macOS (`ScreenCaptureKit`), Android, or iOS capture backends.
- **No GTK/C GUI Toolkits, `.rpm`, or Flatpak Packaging (`v0.1.0`):** The pure-Rust `ksni` + `iced` (`tiny-skia`) tray and Control Sheet is the sole desktop UI. Ubuntu `.deb` packaging (`scripts/build-deb.sh` and GitHub Releases) is included in `v0.1.0`; `.rpm` and Flatpak packaging remain out of scope for `v0.1.0`.
- **No Patent-Encumbered Codec Bundling:** ThrowBeam will never bundle or link `x264`, `x265`, `fdk-aac`, or third-party GPL/LGPL multimedia frameworks. Hardware encode uses runtime-loaded VA-API (`libva-drm.so.2`) with runtime-loaded Cisco BSD `libopenh264.so` as software fallback.
- **No DRM Circumvention or Proprietary Blobs:** ThrowBeam never bypasses protected-content flags and never embeds proprietary Apple FairPlay firmware or keys.
- **Best-Effort Community Support:** Verified on Ubuntu Wayland (GNOME Mutter, PipeWire `1.6.x`, Intel `iHD` VA-API) targeting Apple TV 4K (`tvOS 27.2`). Other Wayland compositors (KDE Plasma / wlroots) and AMD RadeonSI VA-API are supported on a best-effort community basis via [GitHub Issues](https://github.com/juracm/throwbeam/issues) with a `throwbeam-cli doctor --bundle` report.

---

## License

Copyright (c) 2026 juracm

ThrowBeam is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE) for the full license text.

All third-party dependencies are strictly audited to remain permissive (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `MPL-2.0`, etc.) via `cargo deny check advisories bans licenses sources` against [deny.toml](deny.toml).

### Commercial Licensing

If your organization needs to embed ThrowBeam or `throwbeam-core` in a proprietary or non-GPL product, commercial licensing options are available — please contact the maintainer via [GitHub](https://github.com/juracm/throwbeam) to inquire.

*ThrowBeam is an independent project and is not affiliated with, endorsed by, or sponsored by Apple Inc. AirPlay and Apple TV are trademarks of Apple Inc.*
