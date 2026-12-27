<div align="center">
  <img src="assets/com.throwbeam.ThrowBeam.svg" alt="ThrowBeam logo" width="92" height="92" />
  <h1>ThrowBeam</h1>
  <p><strong>Wirelessly mirror or extend your Linux screen, or cast audio to an Apple TV, AirPlay 2 TV, or AirPlay 2 speaker.</strong></p>

  <p>
    <a href="https://throwbeam.com"><img src="https://img.shields.io/badge/website-throwbeam.com-0A84FF?style=flat-square" alt="Website: throwbeam.com" /></a>
    <a href="https://github.com/juracm/throwbeam/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0%20.deb%20%E2%80%A2%20.rpm%20%E2%80%A2%20Flatpak-2EA44F?style=flat-square" alt="Latest Release: v0.3.0 .deb • .rpm • Flatpak" /></a>
    <a href="https://github.com/juracm/throwbeam/actions/workflows/ci.yml"><img src="https://github.com/juracm/throwbeam/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-0A84FF?style=flat-square" alt="License: GPL-3.0-or-later" /></a>
    <a href="#-features"><img src="https://img.shields.io/badge/platform-Wayland%20%E2%80%A2%20PipeWire%20%E2%80%A2%20Rust-4B5563?style=flat-square" alt="Platform: Wayland • PipeWire • Rust" /></a>
  </p>

  <p>
    <a href="https://throwbeam.com">Website</a> &middot;
    <a href="https://github.com/juracm/throwbeam/releases/tag/v0.3.0">Download</a> &middot;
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
    <td align="center" valign="top" width="33%">
      <img src="assets/screenshots/control-sheet-streaming.png" alt="ThrowBeam Control Sheet mirroring a Linux desktop with 4-way mode switcher, quality presets, and live TV volume controls" width="260" />
      <br />
      <strong>Streaming</strong><br />
      <sub>4-way mode switcher, quality presets &amp; TV volume</sub>
    </td>
    <td align="center" valign="top" width="33%">
      <img src="assets/screenshots/control-sheet-audio-only.png" alt="ThrowBeam Control Sheet streaming lossless ALAC audio only to an AirPlay 2 speaker with NTP clock sync" width="260" />
      <br />
      <strong>Audio Only</strong><br />
      <sub>Lossless ALAC to HomePod &amp; AirPlay 2 speakers</sub>
    </td>
    <td align="center" valign="top" width="33%">
      <img src="assets/screenshots/control-sheet-idle.png" alt="ThrowBeam Control Sheet listing discovered wireless displays and audio-only speakers" width="260" />
      <br />
      <strong>Discovery</strong><br />
      <sub>Automatic Wi-Fi discovery for TVs &amp; speakers</sub>
    </td>
  </tr>
</table>
<table>
  <tr>
    <td align="center" valign="top" width="50%">
      <img src="assets/screenshots/diagnostics-drawer.png" alt="ThrowBeam Stream Diagnostics drawer showing VA-API pipeline, live adaptive bitrate, NTP/PTP clock sync, Wi-Fi signal, and Start at Login toggle" width="340" />
      <br />
      <strong>Stream Diagnostics</strong><br />
      <sub>VA-API pipeline, live ABR bitrate, NTP/PTP sync &amp; Start at Login</sub>
    </td>
    <td align="center" valign="top" width="50%">
      <img src="assets/screenshots/pin-modal.png" alt="ThrowBeam 4-digit PIN pairing dialog for Living Room" width="340" />
      <br />
      <strong>PIN Pairing</strong><br />
      <sub>Guided 4-digit PIN pairing for Apple TV</sub>
    </td>
  </tr>
</table>
</div>

## ✨ Features

- **Screen, window, virtual display & audio-only casting with Now Playing:** Mirror your desktop, share a single window with isolated app audio, add a virtual second display, or cast lossless audio only to HomePod, AirPlay 2 speakers, and TVs via an isolated `ThrowBeam` PipeWire virtual sink (keeping local speakers silent and restoring your default output on stop) with live MPRIS **Now Playing** track title, artist, album, progress, and sanitized local cover art.
- **Automatic discovery, Verified Pairing & broader TV compatibility:** Finds Apple TVs, compatible AirPlay 2 smart TVs (Samsung, LG, Roku, Sony), and AirPlay 2 speakers on your local network automatically, supports direct IP connections with non-LAN & cloud-metadata guards, tracks `Verified (Ed25519)` vs. `Unverified (Transient)` session posture with **Require Verified Pairing**, anti-downgrade identity checks, and `unpair` / **Forget Receiver**, and uses pure-Rust unprivileged NTP clock sync by default with automatic PTP/NTP fallback.
- **Adaptive bitrate & quality presets (`Auto`, `1080p60`, `1080p30`, `720p60`):** Uses Intel and AMD VA-API or experimental NVIDIA NVENC (API 12.0, drivers 550–580+) hardware encoding when available (with automatic OpenH264 or `libx264` software fallback) and adjusts video bitrate live mid-stream as Wi-Fi conditions change.
- **Privacy & session comfort built in:** Automatically stops video casting when your screen locks (**Lock-Screen Privacy Guard**, leaving Audio-Only uninterrupted), keeps your computer awake while video casting via `org.freedesktop.portal.Inhibit`, and saves your preferences atomically (`0600` `settings.json`).
- **Lightweight top-bar tray, Start at Login & CLI:** Sits quietly in your system tray when idle with an optional **Start at Login** toggle (in the tray menu and Control Sheet drawer, supporting `--background` via XDG autostart or Flatpak's Background portal), paired with `throwbeam-cli` for terminal use and automation.
- **8 languages built in:** Automatically matches your system language (English, Español, Français, Deutsch, Português, Italiano, 简体中文, 日本語) with live switching from the tray menu or `--lang`.
- **Hardened open-source Rust & verifiable supply chain:** Written in Rust under `GPL-3.0-or-later` with zero telemetry, constant-time `crypto-bigint` SRP-6a, `RLIMIT_CORE=0` core-dump suppression (`xdg-desktop-portal` compatible), privacy-scrubbed `doctor` reports, deterministic CycloneDX SBOMs, and Sigstore **SLSA Build Provenance** attestations on every release.

## 🚀 Install

### Ubuntu 24.04–26.10 (`.deb`, `amd64` & `arm64`)

Native packages are available for **Intel/AMD (`amd64`)** and **ARM64 (`arm64`, e.g., Snapdragon X / Asahi, experimental)** from the [v0.3.0 release](https://github.com/juracm/throwbeam/releases/tag/v0.3.0) and include both `throwbeam-gui` and `throwbeam-cli`:

**Intel / AMD (`amd64`):**

```bash
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.3.0/throwbeam_0.3.0_amd64.deb
sudo apt install ./throwbeam_0.3.0_amd64.deb
```

**ARM64 (`arm64` — e.g., Snapdragon X / Asahi, experimental):**

```bash
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.3.0/throwbeam_0.3.0_arm64.deb
sudo apt install ./throwbeam_0.3.0_arm64.deb
```

> [!TIP]
> Built on Ubuntu 24.04 LTS and compatible through Ubuntu 26.10. On ARM64 devices without hardware VA-API encoding, install `libopenh264-8` (`sudo apt install libopenh264-8`) or system `libx264` for automatic software fallback. On GNOME, the AppIndicator extension shows the top-bar icon; without it, launching ThrowBeam opens the Control Sheet directly.

### Fedora / openSUSE / RHEL (`.rpm`, `x86_64` & `aarch64`)

Native `.rpm` packages are available for **Intel/AMD (`x86_64`)** and **ARM64 (`aarch64`, e.g., Fedora Asahi Remix, experimental)** from the [v0.3.0 release](https://github.com/juracm/throwbeam/releases/tag/v0.3.0) and include both `throwbeam-gui` and `throwbeam-cli`:

**Intel / AMD (`x86_64`):**

```bash
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.3.0/throwbeam-0.3.0-1.x86_64.rpm
sudo dnf install ./throwbeam-0.3.0-1.x86_64.rpm
```

**ARM64 (`aarch64` — e.g., Fedora Asahi Remix, experimental):**

```bash
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.3.0/throwbeam-0.3.0-1.aarch64.rpm
sudo dnf install ./throwbeam-0.3.0-1.aarch64.rpm
```

### Any Linux Distro (Flatpak, `x86_64` & `aarch64`)

Self-contained Flatpak bundles work across **Fedora, Fedora Asahi Remix (experimental), Arch Linux, Linux Mint, SteamOS, openSUSE, and Ubuntu**, and include both the desktop app and `throwbeam-cli`:

**Intel / AMD (`x86_64`):**

```bash
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.3.0/throwbeam_0.3.0_x86_64.flatpak
flatpak install --user --bundle ./throwbeam_0.3.0_x86_64.flatpak
```

**ARM64 (`aarch64` — e.g., Fedora Asahi Remix, experimental / Snapdragon X):**

```bash
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.3.0/throwbeam_0.3.0_aarch64.flatpak
flatpak install --user --bundle ./throwbeam_0.3.0_aarch64.flatpak
```

> [!TIP]
> The Flatpak automatically uses VA-API hardware encoding on Intel and AMD GPUs, or software H.264 via Flathub's `org.freedesktop.Platform.codecs-extra` (`libx264`) runtime extension on Apple Silicon (**Fedora Asahi Remix (experimental)**), NVIDIA GPUs, and ARM64 devices without VA-API, with no extra packages required.

Launch **ThrowBeam** from your application menu, open the Control Sheet directly, or run `throwbeam-cli` inside the sandbox:

```bash
flatpak run com.throwbeam.ThrowBeam --inspector
flatpak run --command=throwbeam-cli com.throwbeam.ThrowBeam doctor
```

### Verify Releases (SLSA Build Provenance, CycloneDX SBOM & SHA-256)

Every release artifact (`.deb`, `.rpm`, `.flatpak`, `SHA256SUMS.txt`, and CycloneDX SBOM `throwbeam_0.3.0_sbom.cdx.json`) is signed with **SLSA Build Provenance** attestations via GitHub Artifact Attestations (Sigstore OIDC). Verify any downloaded artifact with the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify throwbeam_0.3.0_amd64.deb --repo juracm/throwbeam
gh attestation verify throwbeam-0.3.0-1.x86_64.rpm --repo juracm/throwbeam
gh attestation verify throwbeam_0.3.0_x86_64.flatpak --repo juracm/throwbeam
```

And verify SHA-256 checksums against [SHA256SUMS.txt](https://github.com/juracm/throwbeam/releases/download/v0.3.0/SHA256SUMS.txt):

```bash
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.3.0/SHA256SUMS.txt
gh attestation verify SHA256SUMS.txt --repo juracm/throwbeam
sha256sum -c --ignore-missing SHA256SUMS.txt
```

<details>
<summary><strong>Arch Linux (AUR generator) &amp; Build from Source</strong></summary>

Arch users can generate a deterministic `throwbeam-bin` `PKGBUILD` + `.SRCINFO` from any release's `SHA256SUMS.txt`:

```bash
./scripts/gen-aur-pkgbuild.sh --version 0.3.0 --sums SHA256SUMS.txt --output-dir target/aur
```

Or build from source with Rust `1.89+` (via [rustup](https://rustup.rs/)) and Linux Wayland/PipeWire build libraries:

```bash
git clone https://github.com/juracm/throwbeam.git
cd throwbeam
cargo build --release --locked
```

See [CONTRIBUTING.md](CONTRIBUTING.md#development-setup) for Linux build library packages (Ubuntu, Fedora, Arch) and optional desktop-entry setup.

</details>

## 🎯 Quick Usage

**Desktop App:** Launch **ThrowBeam** from your application menu (or run `throwbeam-gui`) to place the icon in your top bar. Click the tray icon (or run `throwbeam-gui --inspector`) to open the Control Sheet, pick a TV or speaker, and start casting. Enable **Start at Login** from the tray menu or Control Sheet drawer (or launch `throwbeam-gui --background`) to start quietly in the top bar whenever you log in.

**Command Line (`throwbeam-cli`):**

```bash
# Find compatible TVs, displays, and audio-only speakers on your Wi-Fi network
throwbeam-cli discover

# Pair once with a PIN-protected receiver (or revoke later with `unpair`)
throwbeam-cli pair --target 192.0.2.50:7000 --pin 1234
throwbeam-cli unpair 192.0.2.50:7000

# Mirror your screen (optional --quality auto|1080p60|1080p30|720p60, --encoder auto|vaapi|nvenc|openh264|x264, --require-paired)
throwbeam-cli cast --target 192.0.2.50:7000 --monitor --quality auto --require-paired

# Stream lossless audio only to a HomePod, AirPlay 2 speaker, or TV (forwards MPRIS Now Playing; pass --no-metadata to opt out)
throwbeam-cli cast --target 192.0.2.50:7000 --audio-only

# Check system setup, NVENC/VA-API, portals, and security posture (or export a privacy-scrubbed --bundle)
throwbeam-cli doctor
```

## 🩺 Troubleshooting

- **Wayland & PipeWire:** Screen capture requires a Wayland session with `xdg-desktop-portal` and PipeWire (X11-only screen capture is not supported). Audio-only casting only requires PipeWire (routing desktop audio through an isolated `ThrowBeam` virtual sink) and skips the ScreenCast portal.
- **Firewall (UFW):** Discovery and streaming work out of the box with `avahi-daemon` enabled. If a TV does not appear behind a strict firewall, allow UDP `5353` (`sudo ufw allow 5353/udp`) or connect by IP (`throwbeam-cli discover --direct-ip <ip>:7000`).
- **Diagnostics (`throwbeam-cli doctor`):** Run `throwbeam-cli doctor` to check video acceleration, dynamic bitrate readiness, NTP/PTP clock-sync readiness, PipeWire audio-only setup, and speaker/TV discovery, or `throwbeam-cli doctor --bundle` to export a privacy-scrubbed report for bug reports.

## 🤝 Contributing & Developers

- **Workspace crates:** `throwbeam-core` (AirPlay 2 protocol), `throwbeam-linux` (Wayland, PipeWire, and video encoding), `throwbeam-cli` (CLI), and `throwbeam-gui` (top-bar tray & Control Sheet).
- **Contributing & architecture:** See [CONTRIBUTING.md](CONTRIBUTING.md) for workspace invariants, distro dependencies, desktop launcher setup, `--demo-sink` hardware-free testing, and verification commands.
- **Protocol & capture specs:** See [docs/protocol-specs/linux-capture-pipeline.md](docs/protocol-specs/linux-capture-pipeline.md) for the Wayland/PipeWire capture and encode pipeline, [docs/protocol-specs/airplay2-wire-spec.md](docs/protocol-specs/airplay2-wire-spec.md) for the clean-room AirPlay 2 wire specification, and [docs/protocol-specs/v0.2-adaptive-audio-timing.md](docs/protocol-specs/v0.2-adaptive-audio-timing.md) for audio-only sessions, automatic NTP/PTP timing, and closed-loop ABR.
- **Security:** Report security issues privately via [SECURITY.md](SECURITY.md).

## 📜 License & Trademarks

Copyright (c) 2026 juracm

ThrowBeam is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE) for details.

**Commercial Licensing:** Commercial licensing options are available for embedding ThrowBeam in proprietary or non-GPL products; inquire via [GitHub](https://github.com/juracm/throwbeam).

*ThrowBeam is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Apple Inc. AirPlay, Apple TV, HomePod, and MacBook are trademarks of Apple Inc., registered in the U.S. and other countries. All other trademarks are the property of their respective owners.*
