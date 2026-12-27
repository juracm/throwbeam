// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Process runtime security hardening and trusted system binary resolution for Linux.
//!
//! Provides:
//! - [`harden_process_runtime`]: sets `RLIMIT_CORE` soft and hard limits to `0` at startup so
//!   neither the kernel nor `systemd-coredump` ever writes pairing keys, session secrets, or
//!   captured desktop video frames to disk in core dumps (with a clean
//!   `THROWBEAM_ALLOW_COREDUMP=1` developer opt-out).
//!
//!   **Why `prctl(PR_SET_DUMPABLE, 0)` is intentionally NOT called:**
//!   On Linux desktop sessions, calling `prctl(PR_SET_DUMPABLE, 0)` flips ownership of
//!   `/proc/<pid>/root` (and related `/proc/<pid>` entries) to `root:root`. When an unprivileged
//!   `xdg-desktop-portal` daemon inspects the caller via `xdp_app_info_new_from_pid`, it fails to
//!   open `/proc/<pid>/root` and rejects every portal call (`ScreenCast`, `Inhibit`, `Background`)
//!   with `org.freedesktop.DBus.Error.AccessDenied: Portal operation not allowed: Unable to open
//!   /proc/<pid>/root`. Setting `setrlimit(RLIMIT_CORE, {0, 0})` alone suppresses core dumps while
//!   keeping `/proc/<pid>/root` readable for `xdg-desktop-portal`; same-UID `ptrace` isolation is
//!   handled separately by the Linux kernel's Yama `ptrace_scope` LSM.
//! - [`probe_process_hardening_status`]: non-mutating inspection of current `RLIMIT_CORE` and
//!   dumpability posture for [`crate::doctor::DoctorReport`].
//! - [`resolve_trusted_system_binary`]: prefers verified regular, non-world-writable system
//!   binaries in `/usr/bin` and `/bin` before falling back to bare `PATH` lookup (preventing
//!   local `PATH` hijacking when invoking helper tools such as `wpctl` and `pactl`).

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Environment variable that opts out of runtime core-dump suppression for local debugging.
///
/// Only the exact trimmed value `"1"` disables hardening; any other value (or unset) enforces
/// `RLIMIT_CORE = 0` (while keeping `PR_SET_DUMPABLE` at its default so `xdg-desktop-portal`
/// can read `/proc/<pid>/root`).
pub const THROWBEAM_ALLOW_COREDUMP_ENV: &str = "THROWBEAM_ALLOW_COREDUMP";

const TRUSTED_SYSTEM_BIN_DIRS: [&str; 2] = ["/usr/bin", "/bin"];

/// Runtime process hardening posture returned by [`harden_process_runtime`] and
/// [`probe_process_hardening_status`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessHardeningReport {
    /// `true` when `prctl(PR_GET_DUMPABLE)` reports `0`.
    ///
    /// [`harden_process_runtime`] intentionally does **not** set `PR_SET_DUMPABLE = 0` because
    /// flipping `/proc/<pid>/root` to `root:root` causes unprivileged `xdg-desktop-portal` calls
    /// (`ScreenCast`, `Inhibit`, `Background`) to fail with `AccessDenied`. On a normal desktop
    /// session this field therefore reports `false`.
    pub dumpable_disabled: bool,
    /// `true` when `getrlimit(RLIMIT_CORE)` reports both soft and hard limits equal to `0`
    /// (suppressing both kernel core dumps and `systemd-coredump` persistence).
    pub core_dumps_disabled: bool,
    /// `true` when `THROWBEAM_ALLOW_COREDUMP=1` caused runtime hardening to be skipped.
    pub skipped_by_env: bool,
    /// Always `None` (retained for backwards-compatible JSON schema; `prctl(PR_SET_DUMPABLE, 0)`
    /// is intentionally not invoked on Linux desktop processes).
    #[serde(default)]
    pub prctl_error: Option<String>,
    /// Error detail if `setrlimit(RLIMIT_CORE, 0)` failed, if any.
    #[serde(default)]
    pub rlimit_error: Option<String>,
}

impl ProcessHardeningReport {
    /// Returns `true` when `RLIMIT_CORE = 0` core-dump suppression is active.
    ///
    /// `PR_SET_DUMPABLE = 0` is intentionally excluded because it breaks `xdg-desktop-portal`
    /// (`/proc/<pid>/root` ownership flips to `root:root`); Yama `ptrace_scope` handles same-UID
    /// `ptrace` protection separately.
    #[inline]
    pub const fn is_hardened(&self) -> bool {
        self.core_dumps_disabled
    }
}

/// Parses whether a `THROWBEAM_ALLOW_COREDUMP` value explicitly opts out of process hardening.
#[inline]
pub(crate) fn parse_allow_coredump_env(raw: Option<&str>) -> bool {
    raw.map(str::trim) == Some("1")
}

/// Returns `true` when `THROWBEAM_ALLOW_COREDUMP=1` is set in the process environment.
pub fn is_coredump_override_set() -> bool {
    let val = env::var(THROWBEAM_ALLOW_COREDUMP_ENV).ok();
    parse_allow_coredump_env(val.as_deref())
}

fn query_pr_get_dumpable() -> Option<i32> {
    // SAFETY: `prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)` takes no pointers and returns `0`, `1`, `2`,
    // or `-1` on error. Passing explicit zero `c_ulong` variadic arguments matches the Linux ABI.
    let rc = unsafe {
        libc::prctl(
            libc::PR_GET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc < 0 {
        None
    } else {
        Some(rc)
    }
}

fn query_rlimit_core_zero() -> bool {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `&mut rlim` is a valid, properly aligned, writable `libc::rlimit` struct.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut rlim) };
    rc == 0 && rlim.rlim_cur == 0 && rlim.rlim_max == 0
}

fn set_rlimit_core_zero() -> Result<(), String> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `&zero` points to a valid, initialized `libc::rlimit` struct for the duration of the
    // `setrlimit` syscall.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

/// Non-destructively inspects the current process's `RLIMIT_CORE` and dumpability posture
/// without mutating kernel process attributes.
pub fn probe_process_hardening_status() -> ProcessHardeningReport {
    ProcessHardeningReport {
        dumpable_disabled: query_pr_get_dumpable() == Some(0),
        core_dumps_disabled: query_rlimit_core_zero(),
        skipped_by_env: is_coredump_override_set(),
        prctl_error: None,
        rlimit_error: None,
    }
}

/// Applies Linux process runtime core-dump suppression (`setrlimit(RLIMIT_CORE, {0, 0})`)
/// unless `THROWBEAM_ALLOW_COREDUMP=1` is set.
///
/// Intentionally does **not** call `prctl(PR_SET_DUMPABLE, 0)`: setting the process non-dumpable
/// changes `/proc/<pid>/root` ownership to `root:root`, causing unprivileged `xdg-desktop-portal`
/// (`xdp_app_info_new_from_pid`) to fail `ScreenCast`, `Inhibit`, and `Background` portal calls
/// with `AccessDenied`. Setting `RLIMIT_CORE = 0` alone blocks both kernel core dumps and
/// `systemd-coredump` from persisting process RAM to disk, while kernel Yama `ptrace_scope`
/// handles same-UID `ptrace` protection separately.
///
/// Safe to call at startup of `throwbeam-gui` and `throwbeam-cli` (and idempotent if invoked
/// more than once). Returns a [`ProcessHardeningReport`] suitable for diagnostics and logging.
pub fn harden_process_runtime() -> ProcessHardeningReport {
    harden_process_runtime_with_override(is_coredump_override_set())
}

fn harden_process_runtime_with_override(allow_coredump: bool) -> ProcessHardeningReport {
    if allow_coredump {
        return ProcessHardeningReport {
            dumpable_disabled: query_pr_get_dumpable() == Some(0),
            core_dumps_disabled: query_rlimit_core_zero(),
            skipped_by_env: true,
            prctl_error: None,
            rlimit_error: None,
        };
    }

    let rlimit_error = set_rlimit_core_zero().err();

    ProcessHardeningReport {
        dumpable_disabled: query_pr_get_dumpable() == Some(0),
        core_dumps_disabled: query_rlimit_core_zero(),
        skipped_by_env: false,
        prctl_error: None,
        rlimit_error,
    }
}

/// Validates that `name` is a single bare executable filename with no path separators, NUL bytes,
/// or directory traversal components.
fn is_safe_binary_basename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Checks whether `dir` exists as a directory and is not world-writable (`mode & 0o002 == 0`).
fn is_trusted_binary_dir(dir: &Path) -> bool {
    let Ok(meta) = fs::metadata(dir) else {
        return false;
    };
    meta.is_dir() && (meta.permissions().mode() & 0o002) == 0
}

/// Checks whether `candidate` is a regular file (not a symlink/FIFO/directory), has at least one
/// execute bit set, and is not world-writable (`mode & 0o002 == 0`).
fn is_verified_trusted_binary(candidate: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(candidate) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let mode = meta.permissions().mode();
    let not_world_writable = (mode & 0o002) == 0;
    let executable = (mode & 0o111) != 0;
    not_world_writable && executable
}

/// Resolves a trusted system binary by checking `/usr/bin/<name>` and `/bin/<name>` (verifying
/// the directory is not world-writable and the candidate is a regular executable file that is
/// not a symlink and not world-writable) before falling back to the bare `PATH` name.
///
/// Intended for invoking system helper utilities such as `wpctl` and `pactl` without exposing
/// ThrowBeam to local `PATH`-hijacking when standard system binaries are present.
pub fn resolve_trusted_system_binary(name: &str) -> PathBuf {
    let dirs = [
        Path::new(TRUSTED_SYSTEM_BIN_DIRS[0]),
        Path::new(TRUSTED_SYSTEM_BIN_DIRS[1]),
    ];
    resolve_trusted_system_binary_in(name, &dirs)
}

pub(crate) fn resolve_trusted_system_binary_in(name: &str, trusted_dirs: &[&Path]) -> PathBuf {
    if !is_safe_binary_basename(name) {
        return PathBuf::from(name);
    }
    for dir in trusted_dirs {
        if !is_trusted_binary_dir(dir) {
            continue;
        }
        let candidate = dir.join(name);
        if is_verified_trusted_binary(&candidate) {
            return candidate;
        }
    }
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "throwbeam_hardening_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn test_parse_allow_coredump_env_only_accepts_exact_one() {
        assert!(parse_allow_coredump_env(Some("1")));
        assert!(parse_allow_coredump_env(Some(" 1 \n")));
        assert!(!parse_allow_coredump_env(None));
        assert!(!parse_allow_coredump_env(Some("")));
        assert!(!parse_allow_coredump_env(Some("0")));
        assert!(!parse_allow_coredump_env(Some("true")));
        assert!(!parse_allow_coredump_env(Some("yes")));
        assert!(!parse_allow_coredump_env(Some("10")));
    }

    #[test]
    fn test_harden_process_runtime_skip_and_enforce() {
        // Explicit opt-out skips kernel mutation cleanly.
        let skipped = harden_process_runtime_with_override(true);
        assert!(skipped.skipped_by_env);
        assert!(skipped.prctl_error.is_none());
        assert!(skipped.rlimit_error.is_none());

        // Enforcing hardening sets RLIMIT_CORE=0 WITHOUT calling PR_SET_DUMPABLE=0 so
        // unprivileged xdg-desktop-portal can still open /proc/<pid>/root.
        let enforced = harden_process_runtime_with_override(false);
        assert!(!enforced.skipped_by_env);
        assert!(enforced.prctl_error.is_none());
        assert!(enforced.rlimit_error.is_none());
        assert!(!enforced.dumpable_disabled);
        assert!(enforced.core_dumps_disabled);
        assert!(enforced.is_hardened());

        // Public entry point is idempotent and must preserve /proc/self/root readability
        // (regression guard for xdg-desktop-portal xdp_app_info_new_from_pid).
        let after_public = harden_process_runtime();
        assert!(!after_public.dumpable_disabled);
        assert!(after_public.core_dumps_disabled);
        assert!(after_public.is_hardened());
        assert!(
            std::fs::metadata("/proc/self/root").is_ok(),
            "/proc/self/root must remain readable for xdg-desktop-portal after harden_process_runtime()"
        );

        // Subsequent non-mutating probe observes the hardened RLIMIT_CORE=0 posture without
        // disabling dumpability.
        let probed = probe_process_hardening_status();
        assert!(!probed.dumpable_disabled);
        assert!(probed.core_dumps_disabled);
        assert!(probed.is_hardened());

        // Verify ProcessHardeningReport::is_hardened tracks core_dumps_disabled directly.
        assert!(ProcessHardeningReport {
            dumpable_disabled: false,
            core_dumps_disabled: true,
            ..Default::default()
        }
        .is_hardened());
        assert!(!ProcessHardeningReport {
            dumpable_disabled: true,
            core_dumps_disabled: false,
            ..Default::default()
        }
        .is_hardened());
    }

    #[test]
    fn test_resolve_trusted_system_binary_validates_regular_non_world_writable_executable() {
        let root = make_temp_dir("trusted_bin");
        let dir_primary = root.join("usr_bin");
        let dir_secondary = root.join("bin");
        fs::create_dir_all(&dir_primary).expect("create primary dir");
        fs::create_dir_all(&dir_secondary).expect("create secondary dir");

        // 1. World-writable file in primary dir must be rejected; clean regular executable in
        //    secondary dir must be chosen instead.
        let ww_bin = dir_primary.join("pactl");
        fs::write(&ww_bin, b"#!/bin/sh\n").expect("write world-writable stub");
        fs::set_permissions(&ww_bin, fs::Permissions::from_mode(0o777))
            .expect("chmod 0777 world-writable");

        let clean_bin = dir_secondary.join("pactl");
        fs::write(&clean_bin, b"#!/bin/sh\n").expect("write clean stub");
        fs::set_permissions(&clean_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 clean");

        let resolved = resolve_trusted_system_binary_in(
            "pactl",
            &[dir_primary.as_path(), dir_secondary.as_path()],
        );
        assert_eq!(resolved, clean_bin);

        // 2. Symlink in primary dir must be rejected, falling back to bare PATH name when absent elsewhere.
        let link_target = root.join("real_wpctl");
        fs::write(&link_target, b"#!/bin/sh\n").expect("write target");
        fs::set_permissions(&link_target, fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 target");
        let link_bin = dir_primary.join("wpctl");
        symlink(&link_target, &link_bin).expect("create symlink");

        let wpctl_resolved = resolve_trusted_system_binary_in(
            "wpctl",
            &[dir_primary.as_path(), dir_secondary.as_path()],
        );
        assert_eq!(wpctl_resolved, PathBuf::from("wpctl"));

        // 3. Non-executable regular file (0644) must be rejected.
        let non_exec = dir_primary.join("data_only");
        fs::write(&non_exec, b"not executable").expect("write non-exec");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert_eq!(
            resolve_trusted_system_binary_in("data_only", &[dir_primary.as_path()]),
            PathBuf::from("data_only")
        );

        // 4. Directory with executable bit must be rejected.
        let sub_dir = dir_primary.join("subdir_tool");
        fs::create_dir_all(&sub_dir).expect("create subdir");
        assert_eq!(
            resolve_trusted_system_binary_in("subdir_tool", &[dir_primary.as_path()]),
            PathBuf::from("subdir_tool")
        );

        // 5. Path traversal / slash / empty names must never be joined onto trusted dirs.
        for unsafe_name in ["", ".", "..", "../pactl", "/usr/bin/pactl", "a/b"] {
            assert_eq!(
                resolve_trusted_system_binary_in(
                    unsafe_name,
                    &[dir_primary.as_path(), dir_secondary.as_path()]
                ),
                PathBuf::from(unsafe_name)
            );
        }

        // 6. World-writable parent directory (0777) must be skipped even if binary inside is 0755.
        let ww_dir = root.join("ww_bin");
        fs::create_dir_all(&ww_dir).expect("create ww dir");
        let inside_ww = ww_dir.join("helper");
        fs::write(&inside_ww, b"#!/bin/sh\n").expect("write helper");
        fs::set_permissions(&inside_ww, fs::Permissions::from_mode(0o755))
            .expect("chmod 0755 helper");
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).expect("chmod 0777 dir");
        assert_eq!(
            resolve_trusted_system_binary_in("helper", &[ww_dir.as_path()]),
            PathBuf::from("helper")
        );
        let _ = fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o755));

        // 7. Standard system lookup falls back cleanly for nonexistent tool.
        assert_eq!(
            resolve_trusted_system_binary("throwbeam_nonexistent_tool_xyz"),
            PathBuf::from("throwbeam_nonexistent_tool_xyz")
        );

        let _ = fs::remove_dir_all(&root);
    }
}
