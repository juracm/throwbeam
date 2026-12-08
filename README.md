<div align="center">
  <img src="assets/com.throwbeam.ThrowBeam.svg" alt="ThrowBeam logo" width="92" height="92" />
  <h1>ThrowBeam</h1>
  <p><strong>Wirelessly mirror or extend your Linux screen and audio to an Apple TV or AirPlay 2 TV.</strong></p>

  <p>
    <a href="https://throwbeam.com"><img src="https://img.shields.io/badge/website-throwbeam.com-0A84FF?style=flat-square" alt="Website: throwbeam.com" /></a>
    <a href="https://github.com/juracm/throwbeam/releases/tag/v0.1.1"><img src="https://img.shields.io/badge/release-v0.1.1%20.deb%20%E2%80%A2%20Flatpak-2EA44F?style=flat-square" alt="Latest Release: v0.1.1 .deb • Flatpak" /></a>
    <a href="https://github.com/juracm/throwbeam/actions/workflows/ci.yml"><img src="https://github.com/juracm/throwbeam/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-0A84FF?style=flat-square" alt="License: GPL-3.0-or-later" /></a>
    <a href="#-features"><img src="https://img.shields.io/badge/platform-Wayland%20%E2%80%A2%20PipeWire%20%E2%80%A2%20Rust-4B5563?style=flat-square" alt="Platform: Wayland • PipeWire • Rust" /></a>
  </p>

  <p>
    <a href="https://throwbeam.com">Website</a> &middot;
    <a href="https://github.com/juracm/throwbeam/releases/tag/v0.1.1">Download</a> &middot;
    <a href="#-demo">Demo</a> &middot;
    <a href="#-screenshots">Screenshots</a> &middot;
    <a href="#-install">Install</a> &middot;
    <a href="#-why-throwbeam">Why ThrowBeam</a>
  </p>
</div>

## 💡 Why ThrowBeam?

I use an Ubuntu laptop every day, and it always annoyed me having to grab a MacBook just to throw something on my Apple TV. ThrowBeam started as a way to fix that.

> [!NOTE]
> **Help expand ThrowBeam!** Right now it's built around the setup I use every day, and I'd love help testing and expanding support across more Linux distros, desktops, GPUs, and TVs. Bug reports, hardware notes, and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to get involved.

## 🎬 Demo

<div align="center">
  <img src="assets/demo.webp" alt="Unedited demo of ThrowBeam casting an Ubuntu laptop desktop over Wi-Fi to an Apple TV" width="320" />
  <br />
  <sub>Unedited recording &middot; Ubuntu laptop casting over Wi-Fi to an Apple TV &middot; <a href="https://throwbeam.com/#demo">Watch HD loop on throwbeam.com</a></sub>
</div>

## 📸 Screenshots

<div align="center">
<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="assets/screenshots/control-sheet-streaming.png" alt="ThrowBeam Control Sheet mirroring a desktop with live volume and display controls" width="340" />
      <br />
      <strong>Streaming</strong><br />
      <sub>Live mirror, window, virtual display &amp; TV volume controls</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="assets/screenshots/control-sheet-idle.png" alt="ThrowBeam Control Sheet listing discovered TVs and receivers" width="340" />
      <br />
      <strong>Discovery</strong><br />
      <sub>Automatic local network discovery &amp; quick connect</sub>
    </td>
  </tr>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="assets/screenshots/diagnostics-drawer.png" alt="ThrowBeam Stream Diagnostics drawer showing video quality, hardware acceleration, and connection status" width="340" />
      <br />
      <strong>Stream Diagnostics</strong><br />
      <sub>Video quality, hardware acceleration &amp; live status</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="assets/screenshots/pin-modal.png" alt="ThrowBeam 4-digit PIN pairing dialog" width="340" />
      <br />
      <strong>PIN Pairing</strong><br />
      <sub>Guided 4-digit PIN pairing for Apple TV</sub>
    </td>
  </tr>
</table>
</div>

## ✨ Features

- **Screen, window & virtual display casting:** Mirror your desktop, share a single window with isolated app audio, or add a virtual second display on Wayland and PipeWire.
- **Automatic Wi-Fi discovery & 4-digit PIN pairing:** Finds Apple TVs and compatible AirPlay 2 TVs on your local network automatically, supports direct IP connections, and guides you through 4-digit PIN pairing.
- **Hardware-accelerated 1080p60 video:** Uses Intel and AMD VA-API hardware encoding when available, with automatic runtime software fallback (OpenH264 or libx264) on other GPUs and ARM64 devices.
- **Live mode switching & TV volume:** Switch between mirror, window, and virtual display modes without disconnecting, and adjust TV volume directly from the Control Sheet.
- **Lightweight top-bar tray + CLI:** Sits quietly in your system tray when idle, paired with `throwbeam-cli` for terminal use and automation.
- **8 languages built in:** Automatically matches your system language (English, Español, Français, Deutsch, Português, Italiano, 简体中文, 日本語) with live switching from the tray menu or `--lang`.
- **Open-source Rust & zero telemetry:** Written in Rust under `GPL-3.0-or-later` with zero telemetry, no accounts, and privacy-scrubbed diagnostic reports.

## 🚀 Install

### Ubuntu 24.04–26.10 (`.deb`, `amd64` & `arm64`)

Native packages are available for **Intel/AMD (`amd64`)** and **ARM64 (`arm64`, e.g., Snapdragon X / Asahi, experimental)** from the [v0.1.1 release](https://github.com/juracm/throwbeam/releases/tag/v0.1.1) and include both `throwbeam-gui` and `throwbeam-cli`:

```bash
# Intel / AMD (amd64)
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.1/throwbeam_0.1.1_amd64.deb
sudo apt install ./throwbeam_0.1.1_amd64.deb

# ARM64 Linux laptops (e.g., Snapdragon X / Asahi, experimental)
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.1/throwbeam_0.1.1_arm64.deb
sudo apt install ./throwbeam_0.1.1_arm64.deb
```

Verify checksums with [SHA256SUMS.txt](https://github.com/juracm/throwbeam/releases/download/v0.1.1/SHA256SUMS.txt) on the [v0.1.1 release page](https://github.com/juracm/throwbeam/releases/tag/v0.1.1).

> [!TIP]
> Built on Ubuntu 24.04 LTS and compatible through Ubuntu 26.10. On ARM64 devices without hardware VA-API encoding, install `libopenh264-8` (`sudo apt install libopenh264-8`) or system `libx264` for automatic software fallback. On GNOME, the AppIndicator extension shows the top-bar icon; without it, launching ThrowBeam opens the Control Sheet directly.

### Any Linux Distro (Flatpak, `x86_64` & `aarch64`)

Self-contained Flatpak bundles work across **Fedora, Fedora Asahi Remix (experimental), Arch Linux, Linux Mint, SteamOS, openSUSE, and Ubuntu**, and include both the desktop app and `throwbeam-cli`:

```bash
# One-time setup: add Flathub remote for the Freedesktop 25.08 runtime
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo

# Intel / AMD (x86_64)
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.1/throwbeam_0.1.1_x86_64.flatpak
flatpak install --user --bundle ./throwbeam_0.1.1_x86_64.flatpak

# ARM64 (aarch64, e.g., Fedora Asahi Remix (experimental) / Snapdragon X)
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.1/throwbeam_0.1.1_aarch64.flatpak
flatpak install --user --bundle ./throwbeam_0.1.1_aarch64.flatpak
```

> [!TIP]
> The Flatpak automatically uses VA-API hardware encoding on Intel and AMD GPUs, or software H.264 via Flathub's `org.freedesktop.Platform.codecs-extra` (`libx264`) runtime extension on Apple Silicon (**Fedora Asahi Remix (experimental)**), NVIDIA GPUs, and ARM64 devices without VA-API, with no extra packages required.

Launch **ThrowBeam** from your application menu, open the Control Sheet directly, or run `throwbeam-cli` inside the sandbox:

```bash
flatpak run com.throwbeam.ThrowBeam --inspector
flatpak run --command=throwbeam-cli com.throwbeam.ThrowBeam doctor
```

Verify checksums with [SHA256SUMS.txt](https://github.com/juracm/throwbeam/releases/download/v0.1.1/SHA256SUMS.txt) on the [v0.1.1 release page](https://github.com/juracm/throwbeam/releases/tag/v0.1.1).

<details>
<summary><strong>Build from Source (Ubuntu, Fedora, Arch)</strong></summary>

Requires Rust `1.89+` (via [rustup](https://rustup.rs/)) and Linux Wayland/PipeWire build libraries:

```bash
git clone https://github.com/juracm/throwbeam.git
cd throwbeam
cargo build --release --locked
```

See [CONTRIBUTING.md](CONTRIBUTING.md#development-setup) for Linux build library packages (Ubuntu, Fedora, Arch) and optional desktop-entry setup.

</details>

## 🎯 Quick Usage

**Desktop App:** Launch **ThrowBeam** from your application menu (or run `throwbeam-gui`) to place the icon in your top bar. Click the tray icon (or run `throwbeam-gui --inspector`) to open the Control Sheet, pick a TV, and start casting.

**Command Line (`throwbeam-cli`):**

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

## 🩺 Troubleshooting

- **Wayland & PipeWire required:** Screen capture requires a Wayland session with `xdg-desktop-portal` and PipeWire. X11-only sessions are not supported for capture.
- **Firewall (UFW):** Discovery and streaming work out of the box with `avahi-daemon` enabled. If a TV does not appear behind a strict firewall, allow UDP `5353` (`sudo ufw allow 5353/udp`) or connect by IP (`throwbeam-cli discover --direct-ip <ip>:7000`).
- **Diagnostics (`throwbeam-cli doctor`):** Run `throwbeam-cli doctor` to verify video acceleration, audio, and discovery, or `throwbeam-cli doctor --bundle` to export a privacy-scrubbed report for bug reports.

## 🤝 Contributing & Developers

- **Workspace crates:** `throwbeam-core` (AirPlay 2 protocol), `throwbeam-linux` (Wayland, PipeWire, and video encoding), `throwbeam-cli` (CLI), and `throwbeam-gui` (top-bar tray & Control Sheet).
- **Contributing & architecture:** See [CONTRIBUTING.md](CONTRIBUTING.md) for workspace invariants, distro dependencies, desktop launcher setup, `--demo-sink` hardware-free testing, and verification commands.
- **Protocol & capture specs:** See [docs/protocol-specs/linux-capture-pipeline.md](docs/protocol-specs/linux-capture-pipeline.md) for the Wayland/PipeWire capture and encode pipeline, and [docs/protocol-specs/airplay2-wire-spec.md](docs/protocol-specs/airplay2-wire-spec.md) for the clean-room AirPlay 2 wire specification.
- **Security:** Report security issues privately via [SECURITY.md](SECURITY.md).

## 📜 License & Trademarks

Copyright (c) 2026 juracm

ThrowBeam is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE) for details.

**Commercial Licensing:** Commercial licensing options are available for embedding ThrowBeam in proprietary or non-GPL products; inquire via [GitHub](https://github.com/juracm/throwbeam).

*ThrowBeam is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Apple Inc. AirPlay, Apple TV, and MacBook are trademarks of Apple Inc., registered in the U.S. and other countries. All other trademarks are the property of their respective owners.*
