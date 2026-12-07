#!/usr/bin/env bash
# Copyright (c) 2026 juracm
# SPDX-License-Identifier: GPL-3.0-or-later

# ThrowBeam developer environment helper.
# Source this file in your shell:  source scripts/dev-env.sh
# Or execute a command through it: ./scripts/dev-env.sh cargo test --workspace --all-features

_throwbeam_setup_env() {
    local cargo_bin="${CARGO_HOME:-${HOME:-}/.cargo}/bin"
    if [ -n "${HOME:-}" ] || [ -n "${CARGO_HOME:-}" ]; then
        if [ -d "$cargo_bin" ]; then
            case ":${PATH:-}:" in
                *":${cargo_bin}:"*) ;;
                *) export PATH="${cargo_bin}:${PATH:-}" ;;
            esac
        fi
    fi

    # Set LIBCLANG_PATH for pipewire-sys/bindgen if unset
    if [ -z "${LIBCLANG_PATH:-}" ]; then
        local llvm_dir
        for llvm_dir in $(ls -d /usr/lib/llvm-*/lib 2>/dev/null | sort -V -r); do
            if ls "${llvm_dir}"/libclang*.so* >/dev/null 2>&1; then
                export LIBCLANG_PATH="${llvm_dir}"
                break
            fi
        done
    fi

    if [ -z "${LIBCLANG_PATH:-}" ]; then
        local arch cand
        arch="$(uname -m 2>/dev/null || true)"
        for cand in \
            "/usr/lib/${arch}-linux-gnu" \
            /usr/lib/*-linux-gnu* \
            /usr/lib64 \
            /usr/lib; do
            if [ -d "$cand" ] && ls "${cand}"/libclang*.so* >/dev/null 2>&1; then
                export LIBCLANG_PATH="${cand}"
                break
            fi
        done
    fi

    # Restore host XDG/D-Bus session paths and system pkg-config search paths inside Snap terminals
    if [ -n "${SNAP:-}" ]; then
        local uid
        uid="$(id -u)"
        if [ -d "/run/user/${uid}" ]; then
            export XDG_RUNTIME_DIR="/run/user/${uid}"
        fi
        if [ -S "/run/user/${uid}/bus" ]; then
            export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${uid}/bus"
        fi

        local arch pc_dir
        arch="$(uname -m 2>/dev/null || true)"
        for pc_dir in \
            "/usr/lib/${arch}-linux-gnu/pkgconfig" \
            /usr/lib/*-linux-gnu*/pkgconfig \
            /usr/lib64/pkgconfig \
            /usr/lib/pkgconfig \
            /usr/share/pkgconfig; do
            if [ -d "$pc_dir" ]; then
                case ":${PKG_CONFIG_PATH:-}:" in
                    *":${pc_dir}:"*) ;;
                    *) export PKG_CONFIG_PATH="${PKG_CONFIG_PATH:+${PKG_CONFIG_PATH}:}${pc_dir}" ;;
                esac
            fi
        done
    fi
}

_throwbeam_setup_env
unset -f _throwbeam_setup_env

# If executed directly (not sourced) with arguments, exec the requested command
if [ "${BASH_SOURCE[0]}" = "$0" ] && [ "$#" -gt 0 ]; then
    exec "$@"
fi
