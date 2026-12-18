# ThrowBeam Flatpak Packaging & Flathub Submission Guide

This directory contains the Flatpak manifest (`com.throwbeam.ThrowBeam.yml`) and offline Rust crate source manifest (`cargo-sources.json`) for **ThrowBeam** (`com.throwbeam.ThrowBeam`, `GPL-3.0-or-later`).

## Installing a `.flatpak` Bundle

For end-user installation instructions, prebuilt `x86_64` and `aarch64` `.flatpak` bundles (including Fedora Asahi Remix (experimental) `codecs-extra` support), and `SHA256SUMS.txt` verification, see the [Flatpak Install section in README.md](../../README.md#-install).

Quick launch commands inside the sandbox:

```bash
flatpak run com.throwbeam.ThrowBeam --inspector
flatpak run --command=throwbeam-cli com.throwbeam.ThrowBeam doctor --json
```

## Building Locally from Source

Install the Freedesktop `25.08` runtime, SDK, and toolchain extensions:

```bash
flatpak install --user flathub \
  org.freedesktop.Platform//25.08 \
  org.freedesktop.Sdk//25.08 \
  org.freedesktop.Sdk.Extension.rust-stable//25.08 \
  org.freedesktop.Sdk.Extension.llvm21//25.08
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
  repo throwbeam_0.2.1_x86_64.flatpak com.throwbeam.ThrowBeam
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
       tag: v0.2.1
       commit: <v0.2.1-tag-commit-sha>
     - cargo-sources.json
   ```
