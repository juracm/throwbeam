# Copyright (c) 2026 juracm
# SPDX-License-Identifier: GPL-3.0-or-later

%{!?pkg_version: %global pkg_version 0.3.0}
%{!?pkg_release: %global pkg_release 1}
%{!?stagedir: %global stagedir %{_builddir}/throwbeam-stage}
%{!?changelog_date: %global changelog_date Fri Dec 25 2026}

# Release binaries are compiled with Cargo's release profile (strip = "symbols")
# and deterministic --remap-path-prefix flags in scripts/build-rpm.sh.
%global debug_package %{nil}

Name:           throwbeam
Version:        %{pkg_version}
Release:        %{pkg_release}
Summary:        Wireless screen and audio casting for Linux Wayland

License:        GPL-3.0-or-later
URL:            https://throwbeam.com

# Runtime dependencies compatible with both Fedora/RHEL and openSUSE:
# libwayland-client and libxkbcommon are dlopen'd at runtime by Wayland GUI tooling.
Requires:       (pipewire-libs or libpipewire-0_3-0)
Requires:       (libwayland-client or libwayland-client0)
Requires:       (libxkbcommon or libxkbcommon0)

Recommends:     pipewire
Recommends:     xdg-desktop-portal
Recommends:     avahi
Recommends:     libva
Recommends:     dejavu-sans-fonts
Suggests:       wireplumber
Suggests:       mesa-va-drivers
Suggests:       intel-media-driver
Suggests:       openh264

%description
ThrowBeam wirelessly mirrors or extends your Linux Wayland desktop, a single
application window, or a virtual second display with synced lossless audio to
Apple TV and compatible AirPlay 2 TVs and speakers over Wi-Fi.

It uses PipeWire for screen and audio capture, VA-API and experimental NVENC
hardware encoding with automatic OpenH264 or libx264 software fallback, and
includes both the desktop app (throwbeam-gui) and command-line tool
(throwbeam-cli).

%prep
%setup -c -T
cp -p "%{stagedir}/LICENSE" ./LICENSE

%build
# Compiled deterministically with SOURCE_DATE_EPOCH and --remap-path-prefix
# in scripts/build-rpm.sh prior to invoking rpmbuild.

%install
install -Dm0755 "%{stagedir}/usr/bin/throwbeam-gui" \
    "%{buildroot}%{_bindir}/throwbeam-gui"
install -Dm0755 "%{stagedir}/usr/bin/throwbeam-cli" \
    "%{buildroot}%{_bindir}/throwbeam-cli"
install -Dm0644 "%{stagedir}/usr/share/applications/com.throwbeam.ThrowBeam.desktop" \
    "%{buildroot}%{_datadir}/applications/com.throwbeam.ThrowBeam.desktop"
install -Dm0644 "%{stagedir}/usr/share/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg" \
    "%{buildroot}%{_datadir}/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg"
install -Dm0644 "%{stagedir}/usr/share/metainfo/com.throwbeam.ThrowBeam.metainfo.xml" \
    "%{buildroot}%{_datadir}/metainfo/com.throwbeam.ThrowBeam.metainfo.xml"
install -Dm0644 "%{stagedir}/usr/share/man/man1/throwbeam-gui.1" \
    "%{buildroot}%{_mandir}/man1/throwbeam-gui.1"
install -Dm0644 "%{stagedir}/usr/share/man/man1/throwbeam-cli.1" \
    "%{buildroot}%{_mandir}/man1/throwbeam-cli.1"

%check
if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "%{buildroot}%{_datadir}/applications/com.throwbeam.ThrowBeam.desktop"
fi
if command -v appstreamcli >/dev/null 2>&1; then
    appstreamcli validate --no-net "%{buildroot}%{_datadir}/metainfo/com.throwbeam.ThrowBeam.metainfo.xml"
fi

%files
%license LICENSE
%{_bindir}/throwbeam-gui
%{_bindir}/throwbeam-cli
%{_datadir}/applications/com.throwbeam.ThrowBeam.desktop
%{_datadir}/icons/hicolor/scalable/apps/com.throwbeam.ThrowBeam.svg
%{_datadir}/metainfo/com.throwbeam.ThrowBeam.metainfo.xml
%{_mandir}/man1/throwbeam-gui.1*
%{_mandir}/man1/throwbeam-cli.1*

%changelog
* %{changelog_date} juracm <juracm@users.noreply.github.com> - %{pkg_version}-%{pkg_release}
- Release %{pkg_version} (see https://github.com/juracm/throwbeam/releases/tag/v%{pkg_version})
