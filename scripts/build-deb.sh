#!/usr/bin/env bash
# Copyright (c) 2026 juracm
# SPDX-License-Identifier: GPL-3.0-or-later

# Build a unified Debian/Ubuntu .deb package for ThrowBeam (throwbeam-gui + throwbeam-cli).
# Output: target/debian/throwbeam_<version>_<arch>.deb and target/debian/SHA256SUMS.txt

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/build-deb.sh [--skip-build]

Build target/debian/throwbeam_<version>_<arch>.deb containing both
throwbeam-gui and throwbeam-cli along with desktop integration, AppStream
metadata, copyright, changelog, and manpages.

Options:
  --skip-build    Reuse prebuilt target/release/{throwbeam-gui,throwbeam-cli}
  -h, --help      Show this help message and exit
EOF
}

SKIP_BUILD=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --skip-build)
            SKIP_BUILD=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown argument '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PKG_NAME="throwbeam"
MAINTAINER="juracm <juracm@users.noreply.github.com>"
HOMEPAGE="https://throwbeam.com"
REPO_URL="https://github.com/juracm/throwbeam"

# Parse workspace version strictly from [workspace.package] in root Cargo.toml
VERSION="$(awk '
    /^\[workspace\.package\]/ { in_section = 1; next }
    /^\[/ { in_section = 0 }
    in_section && /^[[:space:]]*version[[:space:]]*=/ {
        sub(/^[^"]*"/, "")
        sub(/".*$/, "")
        print
        exit
    }
' "${REPO_ROOT}/Cargo.toml")"

if [ -z "${VERSION}" ]; then
    echo "Error: failed to parse [workspace.package] version from ${REPO_ROOT}/Cargo.toml" >&2
    exit 1
fi

ARCH="$(dpkg --print-architecture)"
if [ -z "${ARCH}" ]; then
    echo "Error: failed to detect Debian architecture via dpkg --print-architecture" >&2
    exit 1
fi

# Default SOURCE_DATE_EPOCH deterministically from HEAD commit timestamp when unset
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        SOURCE_DATE_EPOCH="$(git -C "${REPO_ROOT}" log -1 --format=%ct)"
    else
        SOURCE_DATE_EPOCH="$(date -u +%s)"
    fi
fi
export SOURCE_DATE_EPOCH

echo "==> Building ${PKG_NAME} ${VERSION} (${ARCH}, SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"

if [ "${SKIP_BUILD}" -eq 0 ]; then
    # shellcheck source=scripts/dev-env.sh
    source "${REPO_ROOT}/scripts/dev-env.sh"
    # rustc applies --remap-path-prefix in last-match-wins order: emit least-specific
    # prefixes first so CARGO_HOME (/cargo) and REPO_ROOT (/src) always win over HOME.
    REMAP_FLAGS=""
    if [ -n "${HOME:-}" ]; then
        REMAP_FLAGS="${REMAP_FLAGS:+${REMAP_FLAGS} }--remap-path-prefix=${HOME}=/home/builder"
    fi
    EFFECTIVE_CARGO_HOME="${CARGO_HOME:-${HOME:+${HOME}/.cargo}}"
    if [ -n "${EFFECTIVE_CARGO_HOME}" ]; then
        REMAP_FLAGS="${REMAP_FLAGS:+${REMAP_FLAGS} }--remap-path-prefix=${EFFECTIVE_CARGO_HOME}=/cargo"
    fi
    REMAP_FLAGS="${REMAP_FLAGS:+${REMAP_FLAGS} }--remap-path-prefix=${REPO_ROOT}=/src"
    (
        cd "${REPO_ROOT}"
        # Append path-remapping without overriding Linux default PIE/Full RELRO/NX flags.
        RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }${REMAP_FLAGS}" \
            cargo build --release --locked -p throwbeam-gui -p throwbeam-cli
    )
else
    echo "==> Skipping cargo build (--skip-build); reusing target/release binaries"
fi

GUI_BIN="${REPO_ROOT}/target/release/throwbeam-gui"
CLI_BIN="${REPO_ROOT}/target/release/throwbeam-cli"
DESKTOP_SRC="${REPO_ROOT}/assets/com.throwbeam.ThrowBeam.desktop"
ICON_SRC="${REPO_ROOT}/assets/com.throwbeam.ThrowBeam.svg"
METAINFO_SRC="${REPO_ROOT}/packaging/deb/com.throwbeam.ThrowBeam.metainfo.xml"
COPYRIGHT_SRC="${REPO_ROOT}/packaging/deb/copyright"
GUI_MAN_SRC="${REPO_ROOT}/packaging/deb/throwbeam-gui.1"
CLI_MAN_SRC="${REPO_ROOT}/packaging/deb/throwbeam-cli.1"

for required in \
    "${GUI_BIN}" \
    "${CLI_BIN}" \
    "${DESKTOP_SRC}" \
    "${ICON_SRC}" \
    "${METAINFO_SRC}" \
    "${COPYRIGHT_SRC}" \
    "${GUI_MAN_SRC}" \
    "${CLI_MAN_SRC}"; do
    if [ ! -f "${required}" ]; then
        echo "Error: required file not found: ${required}" >&2
        exit 1
    fi
done

OUT_DIR="${REPO_ROOT}/target/debian"
STAGING="${OUT_DIR}/staging"
DEB_NAME="${PKG_NAME}_${VERSION}_${ARCH}.deb"
DEB_PATH="${OUT_DIR}/${DEB_NAME}"

SHLIB_TMP=""
cleanup() {
    if [ -n "${SHLIB_TMP}" ] && [ -d "${SHLIB_TMP}" ]; then
        rm -rf "${SHLIB_TMP}"
    fi
}
trap cleanup EXIT

rm -rf "${STAGING}"
mkdir -p \
    "${OUT_DIR}" \
    "${STAGING}/usr/bin" \
    "${STAGING}/usr/share/applications" \
    "${STAGING}/usr/share/icons/hicolor/scalable/apps" \
    "${STAGING}/usr/share/metainfo" \
    "${STAGING}/usr/share/doc/${PKG_NAME}" \
    "${STAGING}/usr/share/man/man1"

# Stage binaries and FHS desktop/documentation assets (no /etc/xdg/autostart/)
install -m 0755 "${GUI_BIN}" "${STAGING}/usr/bin/throwbeam-gui"
install -m 0755 "${CLI_BIN}" "${STAGING}/usr/bin/throwbeam-cli"
install -m 0644 "${DESKTOP_SRC}" "${STAGING}/usr/share/applications/com.throwbeam.ThrowBeam.desktop"
install -m 0644 "${ICON_SRC}" "${STAGING}/usr/share/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg"
install -m 0644 "${METAINFO_SRC}" "${STAGING}/usr/share/metainfo/com.throwbeam.ThrowBeam.metainfo.xml"
install -m 0644 "${COPYRIGHT_SRC}" "${STAGING}/usr/share/doc/${PKG_NAME}/copyright"

# Generate native Debian changelog with UTC RFC-2822 timestamp and compress deterministically
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    CHANGELOG_DATE="$(LC_ALL=C date -u -d "@${SOURCE_DATE_EPOCH}" -R)"
else
    CHANGELOG_DATE="$(LC_ALL=C date -u -R)"
fi

CHANGELOG_CONTENT="$(cat <<EOF
${PKG_NAME} (${VERSION}) unstable; urgency=medium

  * Release ${VERSION}.
  * See ${REPO_URL}/releases/tag/v${VERSION} for release notes.

 -- ${MAINTAINER}  ${CHANGELOG_DATE}
EOF
)"

printf '%s\n' "${CHANGELOG_CONTENT}" | gzip -9n > "${STAGING}/usr/share/doc/${PKG_NAME}/changelog.gz"
chmod 0644 "${STAGING}/usr/share/doc/${PKG_NAME}/changelog.gz"

# Compress manpages deterministically
gzip -9n -c "${GUI_MAN_SRC}" > "${STAGING}/usr/share/man/man1/throwbeam-gui.1.gz"
chmod 0644 "${STAGING}/usr/share/man/man1/throwbeam-gui.1.gz"
gzip -9n -c "${CLI_MAN_SRC}" > "${STAGING}/usr/share/man/man1/throwbeam-cli.1.gz"
chmod 0644 "${STAGING}/usr/share/man/man1/throwbeam-cli.1.gz"

# Normalize staged directory permissions to 0755 (avoids umask 0002 lintian issues)
find "${STAGING}" -type d -exec chmod 0755 {} +

# Compute shared library dependencies via dpkg-shlibdeps in a temporary scratch dir
SHLIB_TMP="$(mktemp -d)"
mkdir -p "${SHLIB_TMP}/debian"
cat > "${SHLIB_TMP}/debian/control" <<EOF
Source: ${PKG_NAME}
Section: video
Priority: optional
Maintainer: ${MAINTAINER}

Package: ${PKG_NAME}
Architecture: any
EOF

SHLIBS_RAW="$(
    cd "${SHLIB_TMP}"
    dpkg-shlibdeps -O \
        "${STAGING}/usr/bin/throwbeam-gui" \
        "${STAGING}/usr/bin/throwbeam-cli"
)"

SHLIBS_DEPENDS="$(printf '%s\n' "${SHLIBS_RAW}" | sed -n 's/^shlibs:Depends=//p' | head -n 1)"
if [ -z "${SHLIBS_DEPENDS}" ]; then
    echo "Error: dpkg-shlibdeps did not emit shlibs:Depends" >&2
    exit 1
fi

# Support both t64 (Ubuntu 24.04+) and non-t64 PipeWire runtime package names
if printf '%s' "${SHLIBS_DEPENDS}" | grep -q 'libpipewire-0\.3-0t64'; then
    if ! printf '%s' "${SHLIBS_DEPENDS}" | grep -q '| libpipewire-0\.3-0'; then
        SHLIBS_DEPENDS="$(
            printf '%s' "${SHLIBS_DEPENDS}" \
                | sed -E 's/libpipewire-0\.3-0t64( \([^)]*\))?/& | libpipewire-0.3-0\1/'
        )"
    fi
elif printf '%s' "${SHLIBS_DEPENDS}" | grep -q 'libpipewire-0\.3-0'; then
    if ! printf '%s' "${SHLIBS_DEPENDS}" | grep -q '| libpipewire-0\.3-0t64'; then
        SHLIBS_DEPENDS="$(
            printf '%s' "${SHLIBS_DEPENDS}" \
                | sed -E 's/libpipewire-0\.3-0( \([^)]*\))?/& | libpipewire-0.3-0t64\1/'
        )"
    fi
fi

DEPENDS_LINE="${SHLIBS_DEPENDS}, libwayland-client0, libxkbcommon0"

# Compute installed payload size in KiB prior to adding DEBIAN/ control metadata
INSTALLED_SIZE="$(du -sk "${STAGING}" | awk '{print $1}')"

mkdir -p "${STAGING}/DEBIAN"
chmod 0755 "${STAGING}/DEBIAN"

cat > "${STAGING}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: ${MAINTAINER}
Installed-Size: ${INSTALLED_SIZE}
Section: video
Priority: optional
Homepage: ${HOMEPAGE}
Depends: ${DEPENDS_LINE}
Recommends: pipewire, wireplumber | pulseaudio-utils, xdg-desktop-portal, xdg-desktop-portal-gnome | xdg-desktop-portal-kde | xdg-desktop-portal-wlr | xdg-desktop-portal-backend, libva2, libva-drm2, avahi-daemon, fonts-dejavu-core, libopenh264-8
Suggests: va-driver-all | va-driver, intel-media-va-driver | intel-media-va-driver-non-free, mesa-va-drivers | mesa-libgallium, libx264-165 | libx264-164, gnome-shell-extension-appindicator | gnome-shell-ubuntu-extensions
Description: Wireless screen and audio casting for Linux Wayland
 ThrowBeam wirelessly mirrors or extends your Linux Wayland desktop, a single
 application window, or a virtual second display with synced audio to Apple TV
 and compatible AirPlay 2 TVs over Wi-Fi.
 .
 It uses PipeWire for screen and audio capture, VA-API hardware encoding on
 Intel and AMD GPUs with automatic software fallback, and includes both the
 desktop app (throwbeam-gui) and command-line tool (throwbeam-cli).
EOF
chmod 0644 "${STAGING}/DEBIAN/control"

# Generate sorted DEBIAN/md5sums excluding DEBIAN/
(
    cd "${STAGING}"
    find . -path ./DEBIAN -prune -o -type f -printf '%P\n' \
        | LC_ALL=C sort \
        | xargs -r -d '\n' md5sum > "${STAGING}/DEBIAN/md5sums"
)
chmod 0644 "${STAGING}/DEBIAN/md5sums"

# Clamp staged file timestamps to SOURCE_DATE_EPOCH for reproducible .deb archives
find "${STAGING}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

# Build the .deb package
rm -f "${DEB_PATH}"
dpkg-deb --root-owner-group -Zxz --build "${STAGING}" "${DEB_PATH}"

# Generate basename-only SHA256SUMS.txt inside target/debian/
(
    cd "${OUT_DIR}"
    sha256sum "${DEB_NAME}" > SHA256SUMS.txt
)

# Run packaging validators automatically when available
if command -v desktop-file-validate >/dev/null 2>&1; then
    echo "==> Validating desktop entry (desktop-file-validate)"
    desktop-file-validate "${STAGING}/usr/share/applications/com.throwbeam.ThrowBeam.desktop"
else
    echo "Warning: desktop-file-validate not installed; skipping desktop entry check" >&2
fi

if command -v appstreamcli >/dev/null 2>&1; then
    echo "==> Validating AppStream metadata (appstreamcli validate --no-net)"
    appstreamcli validate --no-net "${STAGING}/usr/share/metainfo/com.throwbeam.ThrowBeam.metainfo.xml"
else
    echo "Warning: appstreamcli not installed; skipping AppStream validation" >&2
fi

if command -v lintian >/dev/null 2>&1; then
    echo "==> Running lintian"
    lintian --fail-on error "${DEB_PATH}"
else
    echo "Warning: lintian not installed; skipping lintian check" >&2
fi

echo "==> Package metadata summary:"
dpkg-deb --info "${DEB_PATH}"
echo "==> Artifact checksum (${OUT_DIR}/SHA256SUMS.txt):"
cat "${OUT_DIR}/SHA256SUMS.txt"
echo "==> Built ${DEB_PATH}"
