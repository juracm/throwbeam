#!/usr/bin/env bash
# Copyright (c) 2026 juracm
# SPDX-License-Identifier: GPL-3.0-or-later

# Deterministically generate Arch AUR `throwbeam-bin` PKGBUILD and .SRCINFO
# from a release version and combined SHA256SUMS.txt.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/gen-aur-pkgbuild.sh --sums <SHA256SUMS.txt> [options]

Generate deterministic Arch AUR `throwbeam-bin` PKGBUILD and .SRCINFO files
referencing the x86_64 and aarch64 GitHub Release .rpm archives.

Options:
  --sums PATH         Path to release SHA256SUMS.txt (required)
  --version VERSION   Release version without leading 'v' (default: Cargo.toml workspace version)
  --pkgrel N          Arch package release number (default: 1)
  --output-dir DIR    Output directory for PKGBUILD and .SRCINFO (default: target/aur)
  -h, --help          Show this help message and exit
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SUMS_FILE=""
VERSION=""
PKGREL="1"
OUT_DIR="${REPO_ROOT}/target/aur"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --sums)
            [ "$#" -ge 2 ] || { echo "Error: --sums requires an argument" >&2; exit 2; }
            SUMS_FILE="$2"
            shift
            ;;
        --version)
            [ "$#" -ge 2 ] || { echo "Error: --version requires an argument" >&2; exit 2; }
            VERSION="$2"
            shift
            ;;
        --pkgrel)
            [ "$#" -ge 2 ] || { echo "Error: --pkgrel requires an argument" >&2; exit 2; }
            PKGREL="$2"
            shift
            ;;
        --output-dir)
            [ "$#" -ge 2 ] || { echo "Error: --output-dir requires an argument" >&2; exit 2; }
            OUT_DIR="$2"
            shift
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

if [ -z "${SUMS_FILE}" ]; then
    echo "Error: --sums <SHA256SUMS.txt> is required" >&2
    usage >&2
    exit 2
fi

if [ ! -f "${SUMS_FILE}" ]; then
    echo "Error: checksum file not found: ${SUMS_FILE}" >&2
    exit 1
fi

if [ -z "${VERSION}" ]; then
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
fi

# Strip an optional leading 'v' if supplied by a tag caller
VERSION="${VERSION#v}"

if ! printf '%s' "${VERSION}" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([_.][A-Za-z0-9.]+)?$'; then
    echo "Error: invalid Arch pkgver '${VERSION}' (must not contain hyphens or shell metacharacters)" >&2
    exit 1
fi

if ! printf '%s' "${PKGREL}" | grep -Eq '^[1-9][0-9]*$'; then
    echo "Error: invalid pkgrel '${PKGREL}' (must be a positive integer)" >&2
    exit 1
fi

extract_sha256() {
    local target_file="$1"
    local sum
    sum="$(awk -v target="${target_file}" '
        NF >= 2 {
            fname = $2
            sub(/^\*/, "", fname)
            sub(/^\.\//, "", fname)
            if (fname == target) {
                print tolower($1)
                exit
            }
        }
    ' "${SUMS_FILE}")"

    if ! printf '%s' "${sum}" | grep -Eq '^[0-9a-f]{64}$'; then
        echo "Error: valid 64-hex SHA-256 entry for '${target_file}' not found in ${SUMS_FILE}" >&2
        exit 1
    fi
    printf '%s' "${sum}"
}

RPM_X86_64="throwbeam-${VERSION}-1.x86_64.rpm"
RPM_AARCH64="throwbeam-${VERSION}-1.aarch64.rpm"
SHA_X86_64="$(extract_sha256 "${RPM_X86_64}")"
SHA_AARCH64="$(extract_sha256 "${RPM_AARCH64}")"

REPO_URL="https://github.com/juracm/throwbeam"
URL_X86_64="${REPO_URL}/releases/download/v${VERSION}/${RPM_X86_64}"
URL_AARCH64="${REPO_URL}/releases/download/v${VERSION}/${RPM_AARCH64}"

mkdir -p "${OUT_DIR}"

cat > "${OUT_DIR}/PKGBUILD" <<EOF
# Maintainer: juracm <juracm@users.noreply.github.com>
# Copyright (c) 2026 juracm
# SPDX-License-Identifier: GPL-3.0-or-later

pkgname=throwbeam-bin
pkgver=${VERSION}
pkgrel=${PKGREL}
pkgdesc='Wireless screen and lossless audio casting for Linux Wayland (AirPlay 2)'
arch=('x86_64' 'aarch64')
url='https://throwbeam.com'
license=('GPL-3.0-or-later')
depends=(
    'gcc-libs'
    'glibc'
    'libxkbcommon'
    'pipewire'
    'wayland'
)
optdepends=(
    'avahi: local network receiver discovery via mDNS D-Bus'
    'libva: VA-API hardware H.264 video encoding (Intel/AMD)'
    'nvidia-utils: experimental NVIDIA NVENC hardware encoding'
    'openh264: software H.264 fallback encoder'
    'ttf-dejavu: fallback sans-serif font for Control Sheet UI'
    'wireplumber: PipeWire session manager and wpctl volume integration'
    'x264: alternative software H.264 fallback encoder'
    'xdg-desktop-portal: Wayland screen, window, and inhibit portal support'
)
provides=('throwbeam')
conflicts=('throwbeam')
options=('!strip' '!debug')
source_x86_64=("${REPO_URL}/releases/download/v\${pkgver}/throwbeam-\${pkgver}-1.x86_64.rpm")
source_aarch64=("${REPO_URL}/releases/download/v\${pkgver}/throwbeam-\${pkgver}-1.aarch64.rpm")
sha256sums_x86_64=('${SHA_X86_64}')
sha256sums_aarch64=('${SHA_AARCH64}')

package() {
    install -Dm755 "\${srcdir}/usr/bin/throwbeam-gui" \
        "\${pkgdir}/usr/bin/throwbeam-gui"
    install -Dm755 "\${srcdir}/usr/bin/throwbeam-cli" \
        "\${pkgdir}/usr/bin/throwbeam-cli"
    install -Dm644 "\${srcdir}/usr/share/applications/com.throwbeam.ThrowBeam.desktop" \
        "\${pkgdir}/usr/share/applications/com.throwbeam.ThrowBeam.desktop"
    install -Dm644 "\${srcdir}/usr/share/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg" \
        "\${pkgdir}/usr/share/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg"
    install -Dm644 "\${srcdir}/usr/share/metainfo/com.throwbeam.ThrowBeam.metainfo.xml" \
        "\${pkgdir}/usr/share/metainfo/com.throwbeam.ThrowBeam.metainfo.xml"
    if [ -f "\${srcdir}/usr/share/man/man1/throwbeam-gui.1.gz" ]; then
        install -Dm644 "\${srcdir}/usr/share/man/man1/throwbeam-gui.1.gz" \
            "\${pkgdir}/usr/share/man/man1/throwbeam-gui.1.gz"
        install -Dm644 "\${srcdir}/usr/share/man/man1/throwbeam-cli.1.gz" \
            "\${pkgdir}/usr/share/man/man1/throwbeam-cli.1.gz"
    else
        install -Dm644 "\${srcdir}/usr/share/man/man1/throwbeam-gui.1" \
            "\${pkgdir}/usr/share/man/man1/throwbeam-gui.1"
        install -Dm644 "\${srcdir}/usr/share/man/man1/throwbeam-cli.1" \
            "\${pkgdir}/usr/share/man/man1/throwbeam-cli.1"
    fi
    install -Dm644 "\${srcdir}/usr/share/licenses/throwbeam/LICENSE" \
        "\${pkgdir}/usr/share/licenses/\${pkgname}/LICENSE"
}
EOF

cat > "${OUT_DIR}/.SRCINFO" <<EOF
pkgbase = throwbeam-bin
	pkgdesc = Wireless screen and lossless audio casting for Linux Wayland (AirPlay 2)
	pkgver = ${VERSION}
	pkgrel = ${PKGREL}
	url = https://throwbeam.com
	arch = x86_64
	arch = aarch64
	license = GPL-3.0-or-later
	depends = gcc-libs
	depends = glibc
	depends = libxkbcommon
	depends = pipewire
	depends = wayland
	optdepends = avahi: local network receiver discovery via mDNS D-Bus
	optdepends = libva: VA-API hardware H.264 video encoding (Intel/AMD)
	optdepends = nvidia-utils: experimental NVIDIA NVENC hardware encoding
	optdepends = openh264: software H.264 fallback encoder
	optdepends = ttf-dejavu: fallback sans-serif font for Control Sheet UI
	optdepends = wireplumber: PipeWire session manager and wpctl volume integration
	optdepends = x264: alternative software H.264 fallback encoder
	optdepends = xdg-desktop-portal: Wayland screen, window, and inhibit portal support
	provides = throwbeam
	conflicts = throwbeam
	options = !strip
	options = !debug
	source_x86_64 = ${URL_X86_64}
	sha256sums_x86_64 = ${SHA_X86_64}
	source_aarch64 = ${URL_AARCH64}
	sha256sums_aarch64 = ${SHA_AARCH64}

pkgname = throwbeam-bin
EOF

chmod 0644 "${OUT_DIR}/PKGBUILD" "${OUT_DIR}/.SRCINFO"
echo "==> Generated ${OUT_DIR}/PKGBUILD and ${OUT_DIR}/.SRCINFO for throwbeam-bin ${VERSION}-${PKGREL}"
