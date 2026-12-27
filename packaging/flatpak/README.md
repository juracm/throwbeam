# ThrowBeam Flatpak Packaging & Flathub Submission Guide

This directory contains the Flatpak manifest (`com.throwbeam.ThrowBeam.yml`) and offline Rust crate source manifest (`cargo-sources.json`) for **ThrowBeam** (`com.throwbeam.ThrowBeam`, `GPL-3.0-or-later`).

## Installing a `.flatpak` Bundle

Prebuilt `x86_64` and `aarch64` `.flatpak` bundles (including Fedora Asahi Remix (experimental) `codecs-extra` support) are published on the [v0.3.0 release page](https://github.com/juracm/throwbeam/releases/tag/v0.3.0) alongside [SHA256SUMS.txt](https://github.com/juracm/throwbeam/releases/download/v0.3.0/SHA256SUMS.txt) (see also the [Install section in README.md](../../README.md#-install)):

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

Quick launch commands inside the sandbox:

```bash
flatpak run com.throwbeam.ThrowBeam --inspector
flatpak run --command=throwbeam-cli com.throwbeam.ThrowBeam doctor --json
```

## Building Locally from Source

Install the Freedesktop `26.08` runtime, SDK, and toolchain extensions:

```bash
flatpak install --user flathub \
  org.freedesktop.Platform//26.08 \
  org.freedesktop.Sdk//26.08 \
  org.freedesktop.Sdk.Extension.rust-stable//26.08 \
  org.freedesktop.Sdk.Extension.llvm22//26.08
```

Build the OSTree repository and standalone `.flatpak` bundle completely offline (after `flatpak-builder` fetches the crates declared in `cargo-sources.json`):

```bash
flatpak-builder \
  --force-clean \
  --repo=repo \
  builddir \
  packaging/flatpak/com.throwbeam.ThrowBeam.yml

flatpak build-bundle \
  --runtime-repo=https://flathub.org/repo/flathub.flatpakrepo \
  repo throwbeam_0.3.0_x86_64.flatpak com.throwbeam.ThrowBeam
```

## Regenerating `cargo-sources.json`

Whenever `Cargo.lock` changes, regenerate `packaging/flatpak/cargo-sources.json` with the zero-dependency Python 3.11+ script:

```bash
python3 scripts/gen-flatpak-cargo-sources.py
python3 scripts/gen-flatpak-cargo-sources.py --check
```

## Sandbox Permissions Rationale

| Permission | Purpose |
| --- | --- |
| `--socket=wayland` | Native Wayland UI rendering (`iced_tiny_skia`) and ScreenCast portal surface |
| `--share=network` | RTSP/NTP/PTP/video/audio streaming and mDNS discovery to LAN receivers |
| `--device=dri` | Zero-copy PipeWire DMA-BUF import and runtime-loaded VA-API hardware encoding |
| `--filesystem=xdg-run/pipewire-0` | Isolated `ThrowBeam` PipeWire virtual sink (`throwbeam_virtual_sink`) for screen mirroring, per-application audio isolation, and standalone audio-only capture |
| `--socket=pulseaudio` | Control Sheet volume slider (`pactl`) for screen-mirroring / virtual-sink audio and `doctor` PulseAudio monitor fallback |
| `--talk-name=org.kde.StatusNotifierWatcher` | Windowless system-tray icon (`StatusNotifierItem` + `DBusMenu`) |
| `--talk-name=org.mpris.MediaPlayer2.*` | Read-only MPRIS2 "Now Playing" track metadata and playback progress during Audio-Only casting (optional; degrades gracefully if revoked) |
| `--system-talk-name=org.freedesktop.Avahi` | Concurrent Avahi D-Bus IPv4 fast-path receiver discovery (`_airplay._tcp` and `_raop._tcp`) alongside UFW-safe mDNS |

## Flathub Submission Checklist

Follow these steps when publishing `com.throwbeam.ThrowBeam` to `flathub/flathub`:

1. **Verify domain ownership:** Host the Flathub verification token at `https://throwbeam.com/.well-known/org.flathub.VerifiedApps.txt` to claim verified ownership of the `com.throwbeam.ThrowBeam` reverse-DNS App ID.
2. **Validate AppStream metadata:** Confirm `appstreamcli validate --no-net packaging/deb/com.throwbeam.ThrowBeam.metainfo.xml` passes and that the pinned screenshot URLs resolve cleanly for Flathub's buildbot to mirror.
3. **Open the `flathub/flathub` PR:** Copy `packaging/flatpak/com.throwbeam.ThrowBeam.yml` and `packaging/flatpak/cargo-sources.json` into the submission branch, replacing the in-repo `type: dir` source with a pinned `type: git` tag source:
   ```yaml
   sources:
     - type: git
       url: https://github.com/juracm/throwbeam.git
       tag: v0.3.0
       commit: <v0.3.0-tag-commit-sha>
     - cargo-sources.json
   ```
