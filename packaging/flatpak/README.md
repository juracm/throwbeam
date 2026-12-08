# ThrowBeam Flatpak Packaging & Flathub Submission Guide

This directory contains the Flatpak manifest (`com.throwbeam.ThrowBeam.yml`) and offline Rust crate source manifest (`cargo-sources.json`) for **ThrowBeam** (`com.throwbeam.ThrowBeam`, `GPL-3.0-or-later`).

## Installing a `.flatpak` Bundle

Official prebuilt dual-arch Flatpak bundles (`x86_64` and `aarch64`) for **Fedora, Fedora Asahi Remix (Apple Silicon — experimental), Arch Linux, Linux Mint, SteamOS, openSUSE, and Ubuntu**, along with [SHA256SUMS.txt](https://github.com/juracm/throwbeam/releases/download/v0.1.1/SHA256SUMS.txt), are published on the [GitHub Releases](https://github.com/juracm/throwbeam/releases/tag/v0.1.1) page. Inside the Freedesktop `25.08` runtime, ThrowBeam automatically uses VA-API hardware encoding on Intel and AMD GPUs or falls back to runtime-loaded `libx264` via Flathub's `org.freedesktop.Platform.codecs-extra` extension on Apple Silicon (Asahi), NVIDIA, and ARM64 devices without VA-API (zero extra packages required):

```bash
# One-time setup: add Flathub remote for the Freedesktop 25.08 runtime
flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo

# Intel / AMD (x86_64)
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.1/throwbeam_0.1.1_x86_64.flatpak
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
flatpak install --user --bundle ./throwbeam_0.1.1_x86_64.flatpak

# ARM64 (aarch64 — e.g., Fedora Asahi Remix / Snapdragon X)
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.1/throwbeam_0.1.1_aarch64.flatpak
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v0.1.1/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
flatpak install --user --bundle ./throwbeam_0.1.1_aarch64.flatpak
```

Launch the desktop tray & Control Sheet or invoke the CLI inside the sandbox:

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
  repo throwbeam_0.1.1_x86_64.flatpak com.throwbeam.ThrowBeam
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
| `--filesystem=xdg-run/pipewire-0` | Ephemeral virtual PipeWire audio sink (`throwbeam_virtual_sink`) and per-application audio isolation |
| `--talk-name=org.kde.StatusNotifierWatcher` | Windowless system-tray icon (`StatusNotifierItem` + `DBusMenu`) |
| `--system-talk-name=org.freedesktop.Avahi` | Concurrent Avahi D-Bus IPv4 fast-path receiver discovery alongside UFW-safe mDNS |

## Flathub Submission Checklist

Follow these three steps when publishing `com.throwbeam.ThrowBeam` to `flathub/flathub`:

1. **Publish the repository:** Switch `juracm/throwbeam` visibility from `PRIVATE` to `PUBLIC` so Flathub builders can fetch the tagged commit and mirror the pinned `v0.1.0` AppStream screenshots in `packaging/deb/com.throwbeam.ThrowBeam.metainfo.xml`.
2. **Verify domain ownership:** Host the Flathub verification token at `https://throwbeam.com/.well-known/org.flathub.VerifiedApps.txt` to claim verified ownership of the `com.throwbeam.ThrowBeam` reverse-DNS App ID.
3. **Open the `flathub/flathub` PR:** Copy `packaging/flatpak/com.throwbeam.ThrowBeam.yml` and `packaging/flatpak/cargo-sources.json` into the submission branch, replacing the in-repo `type: dir` source with a pinned `type: git` tag source:
   ```yaml
   sources:
     - type: git
       url: https://github.com/juracm/throwbeam.git
       tag: v0.1.1
       commit: <v0.1.1-tag-commit-sha>
     - cargo-sources.json
   ```
