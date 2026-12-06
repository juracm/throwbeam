# Contributing to ThrowBeam

Thank you for your interest in contributing to **ThrowBeam**!

Please review our [Code of Conduct](CODE_OF_CONDUCT.md) and [Security Policy](SECURITY.md) before participating.

## Clean-Room & Licensing Guardrails

ThrowBeam (`Copyright (c) 2026 juracm`) is licensed under **GPL-3.0-or-later** (see [LICENSE](LICENSE)). All contributions MUST adhere to the following non-negotiable standards:

1. **Permissive Third-Party Dependencies Only:** Every third-party crate in the dependency graph must pass `cargo deny check advisories bans licenses sources` against [deny.toml](deny.toml). Zero external GPL, LGPL, or AGPL code or bindings are permitted, preserving ThrowBeam's clean-room independence and dual-licensing compatibility.
2. **No Patent-Encumbered Codec Bundling:** Never bundle or link `x264`, `x265`, `fdk-aac`, or GStreamer `gst-plugins-ugly`. Hardware encoding uses runtime `dlopen` of system VA-API (`libva-drm.so.2`) with Cisco's pre-compiled BSD-licensed `libopenh264.so` as a runtime-loaded fallback.
3. **Clean-Room Protocol Implementation:** Never include proprietary firmware blobs, dumped receiver keys, or DRM circumvention code. All AirPlay 2 wire-protocol behavior must be documented in `docs/protocol-specs/`.
4. **Trademark Hygiene:** Refer to AirPlay 2 compatibility descriptively. Keep package names, icons, D-Bus namespaces (`com.throwbeam.*`), and binary names strictly under `ThrowBeam`.

### Contributions & Dual-Licensing

By submitting a pull request, you agree that your contribution is licensed under **GPL-3.0-or-later**. To allow ThrowBeam to maintain commercial dual-licensing options alongside the open-source `GPL-3.0-or-later` release, non-trivial external pull requests may require a contributor license agreement (CLA) before merge.

## Engineering Standards

- **MSRV (`Rust >= 1.89`):** Keep workspace code compatible with `rust-version = "1.89"` (installed via `rustup`).
- **Strict `sans-I/O` Core (`core/`):** New protocol state machines and transitions must live in `throwbeam-core` (`throwbeam_core`) with deterministic socketless unit tests using injected bytes, monotonic timestamps (`TimestampNs`), and `DeterministicRng`.
- **Async Driver Architecture:** `throwbeam-linux`, `throwbeam-gui`, and `throwbeam-cli` (`discover`, `pair`, `test-pattern`, `cast`) drive `AirPlay2Session` + `TokioAirPlay2Client` exclusively. Legacy blocking `std::net` wrappers in `core/` (`PairSetupClient`, `PairVerifyClient`, `RtspSessionManager`, `AirPlay2Sink`, etc.) are marked `#[deprecated]` and retained only for external backwards compatibility; all new code must use `AirPlay2Session` + `TokioAirPlay2Client`.
- **Panic Hygiene:** `#![deny(clippy::unwrap_used)]` and `#![cfg_attr(not(test), deny(clippy::expect_used))]` are enforced workspace-wide. Library crates return typed `CoreError`; `anyhow` is permitted only in binary crates (`cli/`, `gui/`).
- **Zero-VRAM Pure-Rust GUI (`gui/`):** `throwbeam-gui` uses `ksni` + `iced` (`tiny-skia`) with zero `wgpu`, zero GTK/C toolkit bindings, `Shadow::default()`, and opaque `Background::Color` styles so `iced_tiny_skia` partial-damage redraws remain artifact-free.

## Development Setup

### 1. Toolchain (`Rust >= 1.89` via `rustup`)

Ubuntu 24.04's distribution `rustc` package is older than `1.89`. Install Rust via [`rustup`](https://rustup.rs/):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update stable
rustup component add clippy rustfmt
```

### 2. Linux Build & Runtime Dependencies

**Ubuntu / Debian:**

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential clang libclang-dev pkg-config \
  libpipewire-0.3-dev libspa-0.2-dev libwayland-dev libxkbcommon-dev \
  fonts-dejavu-core
```

For runtime testing on a desktop host, also ensure you have VA-API drivers (`intel-media-va-driver` or `mesa-va-drivers`), `avahi-daemon`, `xdg-desktop-portal` (+ compositor backend), `wireplumber` / `pulseaudio-utils`, and optionally Cisco OpenH264 `>= 2.6` (`libopenh264-8`).

**Fedora:**

```bash
sudo dnf install -y gcc clang clang-devel pkgconf-pkg-config \
  pipewire-devel wayland-devel libxkbcommon-devel dejavu-sans-fonts
```

**Arch Linux:**

```bash
sudo pacman -S --needed base-devel clang pkgconf pipewire wayland libxkbcommon ttf-dejavu
```

*(Note: `fonts-dejavu-core` ensures deterministic font metrics in headless `gui/src/render_audit.rs` tests.)*

### 3. Optional: Desktop Launcher for Source Builds

If you install binaries locally via `cargo install --path cli --locked && cargo install --path gui --locked`, you can also install the Wayland desktop entry and scalable icon so your desktop matches `com.throwbeam.ThrowBeam`:

```bash
install -Dm644 assets/com.throwbeam.ThrowBeam.desktop \
  ~/.local/share/applications/com.throwbeam.ThrowBeam.desktop
sed -i "s|^Exec=/usr/bin/throwbeam-gui|Exec=$HOME/.cargo/bin/throwbeam-gui|" \
  ~/.local/share/applications/com.throwbeam.ThrowBeam.desktop
install -Dm644 assets/com.throwbeam.ThrowBeam.svg \
  ~/.local/share/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg
```

## Verification Checklist

Before opening a [pull request](https://github.com/juracm/throwbeam/pulls) (or filing an [issue](https://github.com/juracm/throwbeam/issues)), run the full verification suite:

```bash
source scripts/dev-env.sh
cargo fmt --all -- --check
cargo test --workspace --all-features --locked
cargo test -p throwbeam-core --no-default-features --locked
cargo test --doc --workspace --all-features --locked
cargo test --doc -p throwbeam-core --no-default-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
cargo check --workspace --examples --benches --all-features --locked
cargo deny check advisories bans licenses sources
```

### Local Ubuntu `.deb` Packaging Verification

To build and validate the unified Ubuntu `.deb` package locally (requires `dpkg-dev`; install `desktop-file-utils`, `appstream`, and `lintian` for full metadata and policy checks):

```bash
# Build release binaries and package target/debian/throwbeam_<version>_<arch>.deb
./scripts/build-deb.sh

# Or reuse already-built target/release/{throwbeam-gui,throwbeam-cli} binaries
./scripts/build-deb.sh --skip-build

# Verify checksums
(cd target/debian && sha256sum -c SHA256SUMS.txt)
```

### Hardware-Free Testing (`--demo-sink`)

You do not need an Apple TV or external AirPlay 2 receiver to test the full Wayland + PipeWire + VA-API + `throwbeam-core` pipeline:

```bash
# End-to-end Wayland capture + VA-API + AirPlay 2 loopback
cargo run -p throwbeam-cli -- cast --demo-sink --monitor --duration-secs 10

# Pure throwbeam-core synthetic test pattern into loopback (headless / no Wayland required)
cargo run -p throwbeam-core --features runtime-tokio --example cast_test_pattern -- --demo-sink --duration-secs 3
```
