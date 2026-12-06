# ThrowBeam

[![Website: throwbeam.com](https://img.shields.io/badge/website-throwbeam.com-0A84FF.svg)](https://throwbeam.com)
[![CI](https://github.com/juracm/throwbeam/actions/workflows/ci.yml/badge.svg)](https://github.com/juracm/throwbeam/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

Wirelessly mirror or extend your Linux screen and audio to an Apple TV or AirPlay 2 TV — built natively in Rust for Wayland and PipeWire.

Website: **[throwbeam.com](https://throwbeam.com)**

## Why ThrowBeam?

I built ThrowBeam because I got tired of having to grab my MacBook just to cast to my Apple TV using AirPlay, when all I wanted was to stream straight from my Ubuntu laptop.

Right now it's built around the setup I use every day, and I'd love help testing and expanding support across more operating systems, Linux distros, GPUs, and receivers/hardware. Bug reports, hardware notes, and pull requests are very welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) to get involved.

## Screenshots

| Streaming | Discovery |
| :---: | :---: |
| ![ThrowBeam Control Sheet mirroring a desktop with live volume and display controls](assets/screenshots/control-sheet-streaming.png) | ![ThrowBeam Control Sheet listing discovered TVs and receivers](assets/screenshots/control-sheet-idle.png) |
| **Stream Details** | **PIN Pairing** |
| ![ThrowBeam Stream Details drawer showing video quality, hardware acceleration, and connection status](assets/screenshots/diagnostics-drawer.png) | ![ThrowBeam 4-digit PIN pairing dialog](assets/screenshots/pin-modal.png) |

## Features

- **Screen, window, and audio casting:** Mirror your desktop, share a single window with isolated app audio, or add a virtual second display on Wayland and PipeWire.
- **Automatic Wi-Fi discovery & PIN pairing:** Finds Apple TVs and compatible AirPlay 2 TVs on your local network automatically, supports direct IP connections, and handles 4-digit PIN pairing.
- **Smooth hardware-accelerated video:** Uses Intel and AMD graphics hardware (VA-API) for crisp 1080p60 video, with automatic software fallback (OpenH264) when hardware encoding isn't available.
- **Live desktop controls:** Switch between mirror, window, and virtual display modes without disconnecting, and adjust TV volume directly from the Control Sheet.
- **Lightweight top-bar tray + CLI:** Sits quietly in your system tray when idle, and pairs with `throwbeam-cli` for terminal use and automation.
- **Open-source Rust & private:** Written in Rust under `GPL-3.0-or-later` with zero telemetry, no accounts, and privacy-scrubbed diagnostic reports.

## Install

### Ubuntu 24.04 – 26.10 (`.deb`)

Download and install the latest package from the [v0.1.0 release](https://github.com/juracm/throwbeam/releases/tag/v0.1.0) (includes both `throwbeam-gui` and `throwbeam-cli`):

```bash
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.0/throwbeam_0.1.0_amd64.deb
sudo apt install ./throwbeam_0.1.0_amd64.deb
```

Checksums are available in `SHA256SUMS.txt` on the [v0.1.0 release page](https://github.com/juracm/throwbeam/releases/tag/v0.1.0). *Flatpak coming soon.*

> **Note:** Built on Ubuntu 24.04 LTS and compatible through Ubuntu 26.10. On GNOME, the AppIndicator extension shows the top-bar icon; without it, launching ThrowBeam opens the Control Sheet directly.

### Build from Source

Requires Rust `1.89+` (via [rustup](https://rustup.rs/)) and Linux Wayland/PipeWire build libraries:

```bash
git clone https://github.com/juracm/throwbeam.git
cd throwbeam
cargo build --release --locked
```

See [CONTRIBUTING.md](CONTRIBUTING.md#development-setup) for Linux build library packages (Ubuntu, Fedora, Arch) and optional source desktop-entry setup.

## Quick Usage

### Desktop App

Launch **ThrowBeam** from your application menu (or run `throwbeam-gui`) to place the icon in your top bar. Click the tray icon — or run `throwbeam-gui --controls` — to open the Control Sheet, pick a TV, and start casting.

### Command Line (`throwbeam-cli`)

```bash
# Find compatible TVs and receivers on your Wi-Fi network
throwbeam-cli discover

# Pair once with a PIN-protected receiver
throwbeam-cli pair --target 192.0.2.50:7000 --pin 1234

# Mirror your screen (or use --window / --virtual 1920x1080@60)
throwbeam-cli cast --target 192.0.2.50:7000 --monitor

# Check your system setup or generate a privacy-scrubbed report (--bundle)
throwbeam-cli doctor
```

## Troubleshooting

- **Wayland & PipeWire required:** Screen capture requires a Wayland session with `xdg-desktop-portal` and PipeWire. X11-only sessions are not supported for capture.
- **Firewall (UFW):** Discovery and streaming work out of the box with `avahi-daemon` enabled. If a TV does not appear behind a strict firewall, allow UDP `5353` (`sudo ufw allow 5353/udp`) or connect by IP in the app (`throwbeam-cli discover --direct-ip <ip>:7000`).
- **Diagnostics:** Run `throwbeam-cli doctor` to verify video acceleration, audio, and discovery, or `throwbeam-cli doctor --bundle` to export a privacy-scrubbed report for issues.

## For Developers

- **Workspace crates:** `throwbeam-core` (AirPlay 2 protocol), `throwbeam-linux` (Wayland, PipeWire, and video encoding), `throwbeam-cli` (CLI), and `throwbeam-gui` (top-bar tray & Control Sheet).
- **Contributing & build setup:** See [CONTRIBUTING.md](CONTRIBUTING.md) for distro dependencies, desktop launcher notes, `--demo-sink` local testing, and verification commands.
- **Technical notes:** See [docs/protocol-specs/m3-linux-capture-pipeline.md](docs/protocol-specs/m3-linux-capture-pipeline.md) for capture/encode pipeline details.
- **Security:** Report security issues privately — see [SECURITY.md](SECURITY.md).

## License & Trademarks

Copyright (c) 2026 juracm

ThrowBeam is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE) for details.

### Commercial Licensing

Commercial licensing options are available for embedding ThrowBeam in proprietary or non-GPL products — please inquire via [GitHub](https://github.com/juracm/throwbeam).

*ThrowBeam is an independent project and is not affiliated with, endorsed by, or sponsored by Apple Inc. AirPlay and Apple TV are trademarks of Apple Inc.*
