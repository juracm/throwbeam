#!/usr/bin/env bash
# Copyright (c) 2026 juracm
# SPDX-License-Identifier: GPL-3.0-or-later

# Build a unified Fedora/openSUSE/RHEL .rpm package for ThrowBeam (throwbeam-gui + throwbeam-cli).
# Output: target/rpm/throwbeam-<version>-1.<arch>.rpm and target/rpm/SHA256SUMS.txt

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/build-rpm.sh [--skip-build]

Build target/rpm/throwbeam-<version>-1.<arch>.rpm containing both
throwbeam-gui and throwbeam-cli along with desktop integration, AppStream
metadata, manpages, and LICENSE.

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
PKG_RELEASE="1"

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

if ! command -v rpmbuild >/dev/null 2>&1; then
    echo "Error: rpmbuild is required to build .rpm packages (install rpm-build)" >&2
    exit 1
fi

RPM_ARCH="$(rpm --eval '%{_target_cpu}' 2>/dev/null || uname -m)"
if [ -z "${RPM_ARCH}" ]; then
    echo "Error: failed to detect RPM target architecture" >&2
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

echo "==> Building ${PKG_NAME} ${VERSION}-${PKG_RELEASE} (${RPM_ARCH}, SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"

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
GUI_MAN_SRC="${REPO_ROOT}/packaging/deb/throwbeam-gui.1"
CLI_MAN_SRC="${REPO_ROOT}/packaging/deb/throwbeam-cli.1"
LICENSE_SRC="${REPO_ROOT}/LICENSE"
SPEC_SRC="${REPO_ROOT}/packaging/rpm/throwbeam.spec"

for required in \
    "${GUI_BIN}" \
    "${CLI_BIN}" \
    "${DESKTOP_SRC}" \
    "${ICON_SRC}" \
    "${METAINFO_SRC}" \
    "${GUI_MAN_SRC}" \
    "${CLI_MAN_SRC}" \
    "${LICENSE_SRC}" \
    "${SPEC_SRC}"; do
    if [ ! -f "${required}" ]; then
        echo "Error: required file not found: ${required}" >&2
        exit 1
    fi
done

OUT_DIR="${REPO_ROOT}/target/rpm"
STAGING="${OUT_DIR}/staging"
RPMBUILD_DIR="${OUT_DIR}/rpmbuild"
RPM_NAME="${PKG_NAME}-${VERSION}-${PKG_RELEASE}.${RPM_ARCH}.rpm"
RPM_PATH="${OUT_DIR}/${RPM_NAME}"

rm -rf "${STAGING}" "${RPMBUILD_DIR}"
mkdir -p \
    "${OUT_DIR}" \
    "${STAGING}/usr/bin" \
    "${STAGING}/usr/share/applications" \
    "${STAGING}/usr/share/icons/hicolor/scalable/apps" \
    "${STAGING}/usr/share/metainfo" \
    "${STAGING}/usr/share/man/man1" \
    "${RPMBUILD_DIR}/BUILD" \
    "${RPMBUILD_DIR}/BUILDROOT" \
    "${RPMBUILD_DIR}/RPMS" \
    "${RPMBUILD_DIR}/SOURCES" \
    "${RPMBUILD_DIR}/SPECS" \
    "${RPMBUILD_DIR}/SRPMS"

# Stage binaries and FHS desktop/documentation assets (no /etc/xdg/autostart/)
install -m 0755 "${GUI_BIN}" "${STAGING}/usr/bin/throwbeam-gui"
install -m 0755 "${CLI_BIN}" "${STAGING}/usr/bin/throwbeam-cli"
install -m 0644 "${DESKTOP_SRC}" "${STAGING}/usr/share/applications/com.throwbeam.ThrowBeam.desktop"
install -m 0644 "${ICON_SRC}" "${STAGING}/usr/share/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg"
install -m 0644 "${METAINFO_SRC}" "${STAGING}/usr/share/metainfo/com.throwbeam.ThrowBeam.metainfo.xml"
install -m 0644 "${GUI_MAN_SRC}" "${STAGING}/usr/share/man/man1/throwbeam-gui.1"
install -m 0644 "${CLI_MAN_SRC}" "${STAGING}/usr/share/man/man1/throwbeam-cli.1"
install -m 0644 "${LICENSE_SRC}" "${STAGING}/LICENSE"

find "${STAGING}" -type d -exec chmod 0755 {} +
find "${STAGING}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

CHANGELOG_DATE="$(LC_ALL=C date -u -d "@${SOURCE_DATE_EPOCH}" '+%a %b %d %Y')"

rpmbuild -bb \
    --define "_topdir ${RPMBUILD_DIR}" \
    --define "_build_id_links none" \
    --define "clamp_mtime_to_source_date_epoch 1" \
    --define "use_source_date_epoch_as_buildtime 1" \
    --define "pkg_version ${VERSION}" \
    --define "pkg_release ${PKG_RELEASE}" \
    --define "stagedir ${STAGING}" \
    --define "changelog_date ${CHANGELOG_DATE}" \
    "${SPEC_SRC}"

BUILT_RPM="${RPMBUILD_DIR}/RPMS/${RPM_ARCH}/${RPM_NAME}"
if [ ! -f "${BUILT_RPM}" ]; then
    echo "Error: expected built RPM not found at ${BUILT_RPM}" >&2
    find "${RPMBUILD_DIR}/RPMS" -type f >&2 || true
    exit 1
fi

rm -f "${RPM_PATH}"
cp -p "${BUILT_RPM}" "${RPM_PATH}"

# Generate basename-only SHA256SUMS.txt inside target/rpm/
(
    cd "${OUT_DIR}"
    sha256sum "${RPM_NAME}" > SHA256SUMS.txt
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

if command -v rpmlint >/dev/null 2>&1; then
    echo "==> Running rpmlint"
    rpmlint "${RPM_PATH}"
else
    echo "Warning: rpmlint not installed; skipping rpmlint check" >&2
fi

echo "==> Package metadata summary:"
rpm -qip "${RPM_PATH}"
echo "==> Package file list:"
rpm -qlp "${RPM_PATH}"
echo "==> Artifact checksum (${OUT_DIR}/SHA256SUMS.txt):"
cat "${OUT_DIR}/SHA256SUMS.txt"
echo "==> Built ${RPM_PATH}"
