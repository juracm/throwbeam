// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Real-time PipeWire video capture with zero-copy `DMA-BUF` modifier negotiation.
//!
//! Connects to a Wayland `ScreenCast` PipeWire node, performs GNOME Mutter two-pod DRM format
//! modifier fixation, duplicates multi-plane `DMA-BUF` descriptors via `F_DUPFD_CLOEXEC`, and
//! coordinates asynchronous [`BlitCompletionSignal`] buffer return so the real-time `.process()`
//! callback never blocks on H.264 encoding.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pipewire as pw;
use pw::properties::properties;
use pw::spa;
use spa::buffer::{ChunkFlags, DataType};
use spa::param::format::{MediaSubtype, MediaType};
use spa::param::format_utils::parse_format;
use spa::param::video::{VideoFormat, VideoInfoRaw};
use spa::param::ParamType;
use spa::pod::serialize::PodSerializer;
use spa::pod::{ChoiceValue, Object, Pod, Property, PropertyFlags, Value};
use spa::sys as spa_sys;
use spa::utils::{Choice, ChoiceEnum, ChoiceFlags, Direction, Fraction, Id, Rectangle, SpaTypes};
use throwbeam_core::{CoreError, PixelFormat};

use crate::clock::MonotonicClockBase;
use crate::encoder::vaapi::{
    preferred_render_node_drm_modifiers, DRM_FORMAT_ABGR8888, DRM_FORMAT_ARGB8888,
    DRM_FORMAT_MOD_INVALID, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_NV12, DRM_FORMAT_XBGR8888,
    DRM_FORMAT_XRGB8888,
};
use crate::encoder::{CapturedVideoFrame, DmaBufPlane, VideoInputBuffer};

/// Synchronization signal ensuring GPU VPP blit (`vaSyncSurface`) completes BEFORE the PipeWire
/// DMA-BUF is queued back to GNOME Mutter.
///
/// When created via [`BlitCompletionSignal::with_on_done`], invokes its completion hook at most
/// once when [`Self::notify_done`] is called (or automatically on `Drop` if never signaled),
/// allowing PipeWire's real-time `.process()` callback to return immediately without blocking on
/// H.264 encode while still guaranteeing the DMA-BUF is never returned to Mutter before VPP sync.
#[derive(Default)]
pub struct BlitCompletionSignal {
    done_fast: AtomicBool,
    done: Mutex<bool>,
    cvar: Condvar,
    on_done: Mutex<Option<Box<dyn FnOnce() + Send + 'static>>>,
}

impl BlitCompletionSignal {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            done_fast: AtomicBool::new(false),
            done: Mutex::new(false),
            cvar: Condvar::new(),
            on_done: Mutex::new(None),
        })
    }

    pub fn with_on_done<F>(callback: F) -> Arc<Self>
    where
        F: FnOnce() + Send + 'static,
    {
        Arc::new(Self {
            done_fast: AtomicBool::new(false),
            done: Mutex::new(false),
            cvar: Condvar::new(),
            on_done: Mutex::new(Some(Box::new(callback))),
        })
    }

    pub fn notify_done(&self) {
        let cb = {
            let mut guard = self.done.lock().unwrap_or_else(|e| e.into_inner());
            *guard = true;
            self.done_fast.store(true, Ordering::Release);
            self.cvar.notify_all();
            self.on_done
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
        };
        if let Some(cb) = cb {
            cb();
        }
    }

    pub fn wait_timeout(&self, timeout: Duration) {
        if self.done_fast.load(Ordering::Acquire) {
            return;
        }
        let guard = self.done.lock().unwrap_or_else(|e| e.into_inner());
        if *guard {
            return;
        }
        let _ = self.cvar.wait_timeout_while(guard, timeout, |done| !*done);
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn reset_exclusive(&mut self) {
        self.done_fast.store(false, Ordering::Relaxed);
        *self.done.get_mut().unwrap_or_else(|e| e.into_inner()) = false;
        *self.on_done.get_mut().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl Drop for BlitCompletionSignal {
    fn drop(&mut self) {
        self.notify_done();
    }
}

/// Video frame envelope delivered from the PipeWire capture thread to the encoder worker.
pub struct CapturedVideoEnvelope {
    pub frame: CapturedVideoFrame,
    /// Monotonic capture-source generation (`0` when unversioned; `>= 1` in `LinuxCastPipeline`)
    /// so hot-swapping sources discards stale queued frames without stealing keyframe requests.
    pub source_generation: u64,
    /// When `Some`, the encoder worker MUST invoke `notify_done()` immediately after `encode_frame`
    /// completes GPU blit sync so `pw_video.rs` can safely return the DMA-BUF to Mutter.
    pub blit_done: Option<Arc<BlitCompletionSignal>>,
}

/// Thread-safe, idempotent end-of-source tracker shared between a `PipeWireVideoCapture` stream
/// and its corresponding `PortalStreamHandle` D-Bus session watcher.
///
/// Guarantees:
/// - `signal()` transitions `source_ended` `false -> true` at most once while `running == true`.
/// - Uses `Notify::notify_one()` (storing a permit if no task is currently polling `.notified()`)
///   so async consumers never miss a window-close edge between loop iterations.
/// - Once `mark_stopped()` is called during intentional teardown/hot-swap, any subsequent teardown
///   events from PipeWire or D-Bus are ignored cleanly.
pub(crate) struct SourceEndedTracker {
    running: AtomicBool,
    source_ended: AtomicBool,
    notify: Option<Arc<tokio::sync::Notify>>,
    on_ended: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
}

impl SourceEndedTracker {
    pub(crate) fn new(
        notify: Option<Arc<tokio::sync::Notify>>,
        on_ended: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            running: AtomicBool::new(true),
            source_ended: AtomicBool::new(false),
            notify,
            on_ended,
        })
    }

    #[inline]
    pub(crate) fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_ended(&self) -> bool {
        self.source_ended.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn mark_stopped(&self) {
        self.running.store(false, Ordering::Release);
    }

    /// Marks the capture source as ended if still running, invoking `on_ended` and waking
    /// `notify.notify_one()` at most once.
    pub(crate) fn signal(&self) -> bool {
        if self.running.load(Ordering::Acquire) && !self.source_ended.swap(true, Ordering::AcqRel) {
            if let Some(ref hook) = self.on_ended {
                hook();
            }
            if let Some(ref notify) = self.notify {
                notify.notify_one();
            }
            return true;
        }
        false
    }
}

/// Duplicates a PipeWire `DMA-BUF` file descriptor safely via `fcntl(F_DUPFD_CLOEXEC)` so dropping
/// the returned `OwnedFd` never closes PipeWire's internal buffer pool descriptor.
pub fn dup_fd_cloexec(raw_fd: RawFd) -> Result<OwnedFd, CoreError> {
    if raw_fd < 0 {
        return Err(CoreError::Capture(format!(
            "cannot duplicate invalid DMA-BUF fd {raw_fd}"
        )));
    }
    // SAFETY: `raw_fd >= 0` was validated above; `F_DUPFD_CLOEXEC` duplicates an open descriptor
    // with `FD_CLOEXEC` set or fails with `-1` and `errno` if invalid.
    let duped = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        let os_err = std::io::Error::last_os_error();
        return Err(CoreError::Capture(format!(
            "fcntl(F_DUPFD_CLOEXEC) failed for fd {raw_fd}: {os_err}"
        )));
    }
    // SAFETY: `duped >= 0` is a freshly created file descriptor owned exclusively by us.
    let owned = unsafe { OwnedFd::from_raw_fd(duped) };
    Ok(owned)
}

/// Minimum supported video dimension negotiated over PipeWire (`16x16`).
const MIN_CAPTURE_DIMENSION: u32 = 16;

/// Maximum supported source video dimension negotiated over PipeWire (`8192x8192`).
///
/// Covers portrait 1440p (`1440x2560`), portrait 4K (`2160x3840`), 5K (`5120x2880`),
/// super-ultrawide (`5120x1440` / `7680x2160`), and 8K displays that VA-API VPP / CPU
/// letterboxing downscales cleanly into `1920x1080` or `1280x720`.
const MAX_CAPTURE_DIMENSION: u32 = 8192;

/// Fallback preferred capture size when a caller supplies zero dimensions.
const DEFAULT_FALLBACK_SIZE: (u32, u32) = (1920, 1080);

/// Minimum negotiated/paced target frame rate (`1 fps`).
const MIN_CAPTURE_FPS: u32 = 1;

/// Maximum negotiated/paced target frame rate (`60 fps`).
const MAX_CAPTURE_FPS: u32 = 60;

/// Permissive upper framerate ceiling (`1000 fps`) used on secondary `EnumFormat` fallback pods so
/// compositors advertising a fixed high refresh rate (`75`/`120`/`144`/`240 Hz`) still negotiate
/// cleanly (including zero-copy DMA-BUF) under `1080p30` or `720p60` while [`FramePacer`] caps
/// delivery to `max_fps`.
const PERMISSIVE_MAX_CAPTURE_FPS: u32 = 1000;

#[inline]
fn sanitize_default_size(default_size: (u32, u32)) -> (u32, u32) {
    if default_size.0 == 0 || default_size.1 == 0 {
        DEFAULT_FALLBACK_SIZE
    } else {
        (
            default_size
                .0
                .clamp(MIN_CAPTURE_DIMENSION, MAX_CAPTURE_DIMENSION),
            default_size
                .1
                .clamp(MIN_CAPTURE_DIMENSION, MAX_CAPTURE_DIMENSION),
        )
    }
}

#[inline]
fn sanitize_max_fps(max_fps: u32) -> u32 {
    max_fps.clamp(MIN_CAPTURE_FPS, MAX_CAPTURE_FPS)
}

#[inline]
fn default_stride_for_format(pixel_format: PixelFormat, width: u32) -> u32 {
    match pixel_format {
        PixelFormat::Nv12 | PixelFormat::I420 => width,
        _ => width.saturating_mul(4),
    }
}

/// Phase-locked, jitter-tolerant frame pacer enforcing `max_fps` (`30 fps` for `1080p30`,
/// `60 fps` for `1080p60` / `720p60`) whenever a compositor ignores `SPA_FORMAT_VIDEO_maxFramerate`
/// or emits fixed high-refresh (`60`/`75`/`120`/`144`/`240 Hz`) frames.
#[derive(Debug, Clone, Copy)]
struct FramePacer {
    period_ns: u64,
    early_tolerance_ns: u64,
    min_gap_ns: u64,
    last_forwarded_pts_ns: Option<u64>,
    next_due_pts_ns: Option<u64>,
}

impl FramePacer {
    fn new(max_fps: u32) -> Self {
        let fps = u64::from(sanitize_max_fps(max_fps));
        let period_ns = (1_000_000_000u64 + fps / 2) / fps;
        Self {
            period_ns,
            // Up to 16.7% early tolerance capped at 3 ms (~2.78 ms @ 60 fps, 3.0 ms @ 30 fps)
            // absorbs normal compositor vsync / PipeWire IPC jitter without dropping native
            // 59.94/60 Hz frames or prematurely accepting 240 Hz frames one vsync early at 30 fps.
            early_tolerance_ns: (period_ns / 6).min(3_000_000),
            // Hard half-period anti-burst floor prevents back-to-back catch-up spikes.
            min_gap_ns: period_ns / 2,
            last_forwarded_pts_ns: None,
            next_due_pts_ns: None,
        }
    }

    #[inline]
    fn reset(&mut self) {
        self.last_forwarded_pts_ns = None;
        self.next_due_pts_ns = None;
    }

    /// Returns `true` when a frame at monotonic `pts_ns` is eligible to be forwarded.
    ///
    /// Does not mutate pacer state until [`Self::record_forwarded`] confirms the frame was
    /// valid and accepted into the encoder handoff channel.
    #[inline]
    fn should_accept(&self, pts_ns: u64) -> bool {
        let (Some(last_pts), Some(due)) = (self.last_forwarded_pts_ns, self.next_due_pts_ns) else {
            return true;
        };
        let min_allowed = due
            .saturating_sub(self.early_tolerance_ns)
            .max(last_pts.saturating_add(self.min_gap_ns));
        pts_ns >= min_allowed
    }

    /// Advances the pacing schedule after a valid frame at `pts_ns` has been forwarded.
    #[inline]
    fn record_forwarded(&mut self, pts_ns: u64) {
        let next_due = match self.next_due_pts_ns {
            None => pts_ns.saturating_add(self.period_ns),
            Some(due) if pts_ns >= due.saturating_add(self.period_ns) => {
                // Stream resumed after a static/idle pause: re-anchor cleanly with zero burst debt.
                pts_ns.saturating_add(self.period_ns)
            }
            Some(due) => due.saturating_add(self.period_ns),
        };
        self.last_forwarded_pts_ns = Some(pts_ns);
        self.next_due_pts_ns = Some(next_due);
    }
}

fn spa_video_format_to_throwbeam(fmt: VideoFormat) -> Option<(PixelFormat, u32)> {
    match fmt {
        VideoFormat::NV12 => Some((PixelFormat::Nv12, DRM_FORMAT_NV12)),
        VideoFormat::BGRx => Some((PixelFormat::Bgra8888, DRM_FORMAT_XRGB8888)),
        VideoFormat::BGRA => Some((PixelFormat::Bgra8888, DRM_FORMAT_ARGB8888)),
        VideoFormat::RGBx => Some((PixelFormat::Rgba8888, DRM_FORMAT_XBGR8888)),
        VideoFormat::RGBA => Some((PixelFormat::Rgba8888, DRM_FORMAT_ABGR8888)),
        _ => None,
    }
}

/// Serializes a `SPA_PARAM_EnumFormat` video pod with optional capped vs permissive framerate range.
///
/// Advertises both `SPA_FORMAT_VIDEO_framerate` and `SPA_FORMAT_VIDEO_maxFramerate` so VFR
/// compositors (GNOME Mutter, KDE KWin, niri, modern Hyprland/wlroots — which advertise
/// `framerate = 0/1` plus `maxFramerate`) receive our preset target rate (`30/1` for `1080p30`,
/// `60/1` for `1080p60` / `720p60`).
///
/// When `modifiers` is `Some(mods)`:
/// - Filters out `DRM_FORMAT_MOD_INVALID` so implicit/invalid modifiers are never fixated.
/// - If `fixate` is `false`: advertises `SPA_FORMAT_VIDEO_modifier` with
///   `PropertyFlags::MANDATORY | PropertyFlags::DONT_FIXATE`.
/// - If `fixate` is `true`: advertises the single fixated modifier with `PropertyFlags::MANDATORY`.
fn build_video_enum_format_pod_with_fps_cap(
    default_size: (u32, u32),
    max_fps: u32,
    allow_higher_fps: bool,
    modifiers: Option<&[u64]>,
    fixate: bool,
    fixed_format: Option<VideoFormat>,
) -> Result<Vec<u8>, CoreError> {
    let (def_w, def_h) = sanitize_default_size(default_size);
    let target_fps = sanitize_max_fps(max_fps);
    let cap_fps = if allow_higher_fps {
        PERMISSIVE_MAX_CAPTURE_FPS
    } else {
        target_fps
    };

    let format_prop = if let Some(fmt) = fixed_format {
        Property::new(
            spa_sys::SPA_FORMAT_VIDEO_format,
            Value::Id(Id(fmt.as_raw())),
        )
    } else {
        Property::new(
            spa_sys::SPA_FORMAT_VIDEO_format,
            Value::Choice(ChoiceValue::Id(Choice(
                ChoiceFlags::empty(),
                ChoiceEnum::Enum {
                    default: Id(VideoFormat::BGRx.as_raw()),
                    alternatives: vec![
                        Id(VideoFormat::BGRx.as_raw()),
                        Id(VideoFormat::BGRA.as_raw()),
                        Id(VideoFormat::NV12.as_raw()),
                        Id(VideoFormat::RGBA.as_raw()),
                        Id(VideoFormat::RGBx.as_raw()),
                    ],
                },
            ))),
        )
    };

    let fps_range = Value::Choice(ChoiceValue::Fraction(Choice(
        ChoiceFlags::empty(),
        ChoiceEnum::Range {
            default: Fraction {
                num: target_fps,
                denom: 1,
            },
            min: Fraction { num: 0, denom: 1 },
            max: Fraction {
                num: cap_fps,
                denom: 1,
            },
        },
    )));

    let mut properties = vec![
        Property::new(
            spa_sys::SPA_FORMAT_mediaType,
            Value::Id(Id(MediaType::Video.as_raw())),
        ),
        Property::new(
            spa_sys::SPA_FORMAT_mediaSubtype,
            Value::Id(Id(MediaSubtype::Raw.as_raw())),
        ),
        format_prop,
        Property::new(
            spa_sys::SPA_FORMAT_VIDEO_size,
            Value::Choice(ChoiceValue::Rectangle(Choice(
                ChoiceFlags::empty(),
                ChoiceEnum::Range {
                    default: Rectangle {
                        width: def_w,
                        height: def_h,
                    },
                    min: Rectangle {
                        width: MIN_CAPTURE_DIMENSION,
                        height: MIN_CAPTURE_DIMENSION,
                    },
                    max: Rectangle {
                        width: MAX_CAPTURE_DIMENSION,
                        height: MAX_CAPTURE_DIMENSION,
                    },
                },
            ))),
        ),
        Property::new(spa_sys::SPA_FORMAT_VIDEO_framerate, fps_range.clone()),
        Property::new(spa_sys::SPA_FORMAT_VIDEO_maxFramerate, fps_range),
    ];

    if let Some(mods) = modifiers {
        let valid_mods: Vec<u64> = mods
            .iter()
            .copied()
            .filter(|&m| m != DRM_FORMAT_MOD_INVALID)
            .collect();
        if !valid_mods.is_empty() {
            let prop_val = if fixate {
                Value::Long(valid_mods[0] as i64)
            } else {
                let default_mod = valid_mods[0] as i64;
                let alts: Vec<i64> = valid_mods.iter().map(|&m| m as i64).collect();
                Value::Choice(ChoiceValue::Long(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Enum {
                        default: default_mod,
                        alternatives: alts,
                    },
                )))
            };
            let flags = if fixate {
                PropertyFlags::MANDATORY
            } else {
                PropertyFlags::from_bits_retain(
                    spa_sys::SPA_POD_PROP_FLAG_MANDATORY | spa_sys::SPA_POD_PROP_FLAG_DONT_FIXATE,
                )
            };
            properties.push(Property {
                key: spa_sys::SPA_FORMAT_VIDEO_modifier,
                flags,
                value: prop_val,
            });
        }
    }

    let obj = Value::Object(Object {
        type_: SpaTypes::ObjectParamFormat.as_raw(),
        id: ParamType::EnumFormat.as_raw(),
        properties,
    });

    PodSerializer::serialize(Cursor::new(Vec::new()), &obj)
        .map(|(cursor, _)| cursor.into_inner())
        .map_err(|e| {
            CoreError::Capture(format!(
                "failed to serialize PipeWire video format pod: {e:?}"
            ))
        })
}

/// Serializes a capped `SPA_PARAM_EnumFormat` video pod.
#[cfg(test)]
fn build_video_enum_format_pod(
    default_size: (u32, u32),
    max_fps: u32,
    modifiers: Option<&[u64]>,
    fixate: bool,
    fixed_format: Option<VideoFormat>,
) -> Result<Vec<u8>, CoreError> {
    build_video_enum_format_pod_with_fps_cap(
        default_size,
        max_fps,
        false,
        modifiers,
        fixate,
        fixed_format,
    )
}

/// Builds the prioritized `SPA_PARAM_EnumFormat` pod ladder for stream connection and format-reset
/// renegotiation:
/// - When `prefer_dmabuf` is true: `[dmabuf_capped, dmabuf_permissive, shm_capped, shm_permissive]`.
/// - When `prefer_dmabuf` is false: `[shm_capped, shm_permissive]`.
///
/// Keeping permissive DMA-BUF ahead of SHM ensures fixed high-refresh (`120`/`144`/`240 Hz`) or
/// fixed `60 Hz` compositors under `1080p30` still negotiate zero-copy DMA-BUF while [`FramePacer`]
/// caps delivered frames cleanly to `max_fps`.
fn build_initial_enum_format_pods(
    default_size: (u32, u32),
    max_fps: u32,
    prefer_dmabuf: bool,
    preferred_modifiers: &[u64],
) -> Result<Vec<Vec<u8>>, CoreError> {
    let valid_mods: Vec<u64> = preferred_modifiers
        .iter()
        .copied()
        .filter(|&m| m != DRM_FORMAT_MOD_INVALID)
        .collect();
    let mut pods = Vec::with_capacity(if prefer_dmabuf && !valid_mods.is_empty() {
        4
    } else {
        2
    });
    if prefer_dmabuf && !valid_mods.is_empty() {
        pods.push(build_video_enum_format_pod_with_fps_cap(
            default_size,
            max_fps,
            false,
            Some(&valid_mods),
            false,
            None,
        )?);
        pods.push(build_video_enum_format_pod_with_fps_cap(
            default_size,
            max_fps,
            true,
            Some(&valid_mods),
            false,
            None,
        )?);
    }
    pods.push(build_video_enum_format_pod_with_fps_cap(
        default_size,
        max_fps,
        false,
        None,
        false,
        None,
    )?);
    pods.push(build_video_enum_format_pod_with_fps_cap(
        default_size,
        max_fps,
        true,
        None,
        false,
        None,
    )?);
    Ok(pods)
}

/// Selects the highest-priority explicit DRM modifier supported by both our render node and the
/// compositor's offered modifier list (never selecting `DRM_FORMAT_MOD_INVALID` or unknown vendor
/// modifiers). Returns `None` when the stream should fall back cleanly to SHM/MemFd.
fn select_fixated_modifier(preferred_modifiers: &[u64], offered_mods: &[u64]) -> Option<u64> {
    preferred_modifiers
        .iter()
        .copied()
        .find(|&m| m != DRM_FORMAT_MOD_INVALID && offered_mods.contains(&m))
}

/// Builds the post-fixation `SPA_PARAM_EnumFormat` pod ladder for `param_changed`.
///
/// When `chosen_modifier` is `Some(m)`, advertises fixated DMA-BUF pods (capped then permissive)
/// followed by unrestricted-format SHM fallback pods; when `None`, falls back directly to SHM.
fn build_fixated_enum_format_pods(
    default_size: (u32, u32),
    max_fps: u32,
    chosen_modifier: Option<u64>,
    negotiated_format: VideoFormat,
) -> Result<Vec<Vec<u8>>, CoreError> {
    let mut pods = Vec::with_capacity(if chosen_modifier.is_some() { 4 } else { 2 });
    if let Some(chosen) = chosen_modifier.filter(|&m| m != DRM_FORMAT_MOD_INVALID) {
        pods.push(build_video_enum_format_pod_with_fps_cap(
            default_size,
            max_fps,
            false,
            Some(&[chosen]),
            true,
            Some(negotiated_format),
        )?);
        pods.push(build_video_enum_format_pod_with_fps_cap(
            default_size,
            max_fps,
            true,
            Some(&[chosen]),
            true,
            Some(negotiated_format),
        )?);
    }
    // Leave pixel format unconstrained on SHM fallback pods in case the compositor exposes a
    // different pixel format for MemFd than for DMA-BUF.
    pods.push(build_video_enum_format_pod_with_fps_cap(
        default_size,
        max_fps,
        false,
        None,
        false,
        None,
    )?);
    pods.push(build_video_enum_format_pod_with_fps_cap(
        default_size,
        max_fps,
        true,
        None,
        false,
        None,
    )?);
    Ok(pods)
}

fn build_video_buffers_param_pod(use_dmabuf: bool) -> Result<Vec<u8>, CoreError> {
    let data_types: i32 = if use_dmabuf {
        1 << DataType::DmaBuf.as_raw()
    } else {
        (1 << DataType::MemFd.as_raw()) | (1 << DataType::MemPtr.as_raw())
    };
    let (default_bufs, min_bufs) = if use_dmabuf { (6, 3) } else { (4, 2) };

    let obj = Value::Object(Object {
        type_: SpaTypes::ObjectParamBuffers.as_raw(),
        id: ParamType::Buffers.as_raw(),
        properties: vec![
            Property::new(
                spa_sys::SPA_PARAM_BUFFERS_buffers,
                Value::Choice(ChoiceValue::Int(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: default_bufs,
                        min: min_bufs,
                        max: 8,
                    },
                ))),
            ),
            // Per `spa/param/buffers.h`, `SPA_PARAM_BUFFERS_dataType` is a `SPA_CHOICE_Flags` Int
            // bitmask so `spa_pod_filter` intersects with bitwise AND against compositors emitting
            // either `SPA_CHOICE_Flags` or single-bit `SPA_CHOICE_None` dataType values.
            Property::new(
                spa_sys::SPA_PARAM_BUFFERS_dataType,
                Value::Choice(ChoiceValue::Int(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Flags {
                        default: data_types,
                        flags: Vec::new(),
                    },
                ))),
            ),
        ],
    });

    PodSerializer::serialize(Cursor::new(Vec::new()), &obj)
        .map(|(cursor, _)| cursor.into_inner())
        .map_err(|e| CoreError::Capture(format!("failed to serialize PipeWire buffers pod: {e:?}")))
}

fn build_video_meta_header_pod() -> Result<Vec<u8>, CoreError> {
    let obj = Value::Object(Object {
        type_: SpaTypes::ObjectParamMeta.as_raw(),
        id: ParamType::Meta.as_raw(),
        properties: vec![
            Property::new(
                spa_sys::SPA_PARAM_META_type,
                Value::Id(Id(spa_sys::SPA_META_Header)),
            ),
            Property::new(
                spa_sys::SPA_PARAM_META_size,
                Value::Int(std::mem::size_of::<spa_sys::spa_meta_header>() as i32),
            ),
        ],
    });

    PodSerializer::serialize(Cursor::new(Vec::new()), &obj)
        .map(|(cursor, _)| cursor.into_inner())
        .map_err(|e| CoreError::Capture(format!("failed to serialize PipeWire meta pod: {e:?}")))
}

/// Inspects a negotiated `SPA_PARAM_Format` pod to check whether `SPA_FORMAT_VIDEO_modifier`
/// still carries `DONT_FIXATE` (or an unfixated multi-modifier `SPA_CHOICE_Enum`) and extracts
/// candidate modifiers if present.
fn inspect_modifier_prop(pod: &Pod) -> (bool, bool, Vec<u64>) {
    let Ok(obj) = pod.as_object() else {
        return (false, false, Vec::new());
    };
    let Some(prop) = obj.find_prop(Id(spa_sys::SPA_FORMAT_VIDEO_modifier)) else {
        return (false, false, Vec::new());
    };
    let dont_fixate = prop.flags().bits() & spa_sys::SPA_POD_PROP_FLAG_DONT_FIXATE != 0;
    let val_pod = prop.value();
    let mut mods = Vec::new();
    if let Ok(single) = val_pod.get_long() {
        mods.push(single as u64);
    } else if val_pod.is_choice() {
        // SAFETY: `val_pod.is_choice()` guarantees `val_pod.as_raw_ptr()` points to an 8-byte
        // aligned, valid `spa_pod_choice` whose `pod.size` bounds the trailing choice body.
        // We verify `child.type_ == SPA_TYPE_Long`, `elem_size == 8`, and
        // `body_size >= size_of::<spa_pod_choice_body>()` before reading `count` trailing `i64`
        // modifier entries within the pod buffer.
        unsafe {
            let choice_ptr = val_pod.as_raw_ptr().cast::<spa_sys::spa_pod_choice>();
            let body = &(*choice_ptr).body;
            let child_type = body.child.type_;
            let elem_size = body.child.size as usize;
            let body_size = (*choice_ptr).pod.size as usize;
            let header_size = std::mem::size_of::<spa_sys::spa_pod_choice_body>();
            if child_type == spa_sys::SPA_TYPE_Long && elem_size == 8 && body_size >= header_size {
                let count = (body_size - header_size) / 8;
                let data_ptr = (choice_ptr as *const u8)
                    .add(std::mem::size_of::<spa_sys::spa_pod_choice>())
                    .cast::<i64>();
                for i in 0..count {
                    let m = *data_ptr.add(i) as u64;
                    if !mods.contains(&m) {
                        mods.push(m);
                    }
                }
            }
        }
    }
    let needs_fixation = dont_fixate || (val_pod.is_choice() && mods.len() > 1);
    (true, needs_fixation, mods)
}

/// Packs 1-plane or 2-plane `NV12` system-memory planes into the contiguous `(Y || UV)` layout
/// expected by VA-API CPU upload and software encoders (`OpenH264` / `libx264`).
fn pack_nv12_two_plane_system_memory(
    width: u32,
    height: u32,
    y_plane: &[u8],
    y_stride: u32,
    uv_plane: &[u8],
    uv_stride: u32,
) -> (Vec<u8>, u32) {
    let out_stride = y_stride.max(width) as usize;
    let h = height as usize;
    let uv_h = h.div_ceil(2);
    let y_len = out_stride.saturating_mul(h);
    let uv_len = out_stride.saturating_mul(uv_h);
    let mut out = vec![0u8; y_len.saturating_add(uv_len)];

    let copy_y = y_plane.len().min(y_len);
    out[..copy_y].copy_from_slice(&y_plane[..copy_y]);

    let src_uv_stride = uv_stride.max(width) as usize;
    let row_copy_len = out_stride.min(src_uv_stride);
    for row in 0..uv_h {
        let src_start = row.saturating_mul(src_uv_stride);
        if src_start >= uv_plane.len() {
            break;
        }
        let avail = (uv_plane.len() - src_start).min(row_copy_len);
        let dst_start = y_len.saturating_add(row.saturating_mul(out_stride));
        if dst_start.saturating_add(avail) <= out.len() {
            out[dst_start..dst_start + avail]
                .copy_from_slice(&uv_plane[src_start..src_start + avail]);
        }
    }

    (out, out_stride as u32)
}

/// Debounce window before treating a `param_changed(Format, None)` without format renegotiation
/// as upstream source termination (allows GNOME Mutter window resize / modifier re-fixation to
/// renegotiate cleanly in a few milliseconds without false-positive window-close triggers).
const FORMAT_CLEARED_EOF_GRACE: Duration = Duration::from_millis(400);

/// Active PipeWire video capture stream running on a dedicated real-time thread.
pub struct PipeWireVideoCapture {
    quit_tx: pw::channel::Sender<()>,
    tracker: Arc<SourceEndedTracker>,
    join_handle: Option<JoinHandle<()>>,
}

impl PipeWireVideoCapture {
    /// Spawns a PipeWire video capture thread connected to `portal_fd` / `pw_node_id`.
    pub fn start(
        portal_fd: OwnedFd,
        pw_node_id: u32,
        default_size: (u32, u32),
        max_fps: u32,
        prefer_dmabuf: bool,
        clock_base: Arc<MonotonicClockBase>,
        frame_tx: mpsc::SyncSender<CapturedVideoEnvelope>,
    ) -> Result<Self, CoreError> {
        Self::start_with_eof(
            portal_fd,
            pw_node_id,
            default_size,
            max_fps,
            prefer_dmabuf,
            clock_base,
            frame_tx,
            None,
        )
    }

    /// Spawns a PipeWire video capture thread and notifies `source_ended_notify` immediately if
    /// the upstream portal stream / shared window is closed in GNOME Mutter.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_eof(
        portal_fd: OwnedFd,
        pw_node_id: u32,
        default_size: (u32, u32),
        max_fps: u32,
        prefer_dmabuf: bool,
        clock_base: Arc<MonotonicClockBase>,
        frame_tx: mpsc::SyncSender<CapturedVideoEnvelope>,
        source_ended_notify: Option<Arc<tokio::sync::Notify>>,
    ) -> Result<Self, CoreError> {
        Self::start_for_generation(
            portal_fd,
            pw_node_id,
            default_size,
            max_fps,
            prefer_dmabuf,
            clock_base,
            frame_tx,
            0,
            source_ended_notify,
            None,
        )
    }

    /// Spawns a generation-tagged PipeWire video capture thread with a synchronous `on_ended`
    /// hook (used by `LinuxCastPipeline` to suppress static-screen frame repeats immediately when
    /// a shared window closes).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_for_generation(
        portal_fd: OwnedFd,
        pw_node_id: u32,
        default_size: (u32, u32),
        max_fps: u32,
        prefer_dmabuf: bool,
        clock_base: Arc<MonotonicClockBase>,
        frame_tx: mpsc::SyncSender<CapturedVideoEnvelope>,
        source_generation: u64,
        source_ended_notify: Option<Arc<tokio::sync::Notify>>,
        on_ended: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
    ) -> Result<Self, CoreError> {
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), CoreError>>(1);
        let tracker = SourceEndedTracker::new(source_ended_notify, on_ended);
        let tracker_thread = Arc::clone(&tracker);

        let join_handle = thread::Builder::new()
            .name("throwbeam-pw-video".to_string())
            .spawn(move || {
                pw::init();
                let mut ready_slot = Some(ready_tx);
                let res = run_pw_video_loop(
                    portal_fd,
                    pw_node_id,
                    default_size,
                    max_fps,
                    prefer_dmabuf,
                    clock_base,
                    frame_tx,
                    source_generation,
                    quit_rx,
                    tracker_thread,
                    &mut ready_slot,
                );
                if let Err(e) = res {
                    if let Some(tx) = ready_slot.take() {
                        let _ = tx.send(Err(e.clone()));
                    }
                    eprintln!("[ThrowBeam][pw-video] loop exited with error: {e}");
                }
            })
            .map_err(|e| CoreError::Capture(format!("failed to spawn pw-video thread: {e}")))?;

        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok(Self {
                quit_tx,
                tracker,
                join_handle: Some(join_handle),
            }),
            Ok(Err(e)) => {
                tracker.mark_stopped();
                let _ = join_handle.join();
                Err(e)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                tracker.mark_stopped();
                let _ = quit_tx.send(());
                let _ = join_handle.join();
                Err(CoreError::Capture(
                    "timed out waiting for PipeWire video stream initialization".to_string(),
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                tracker.mark_stopped();
                let _ = join_handle.join();
                Err(CoreError::Capture(
                    "PipeWire video capture thread exited before stream initialization completed"
                        .to_string(),
                ))
            }
        }
    }

    pub(crate) fn tracker(&self) -> Arc<SourceEndedTracker> {
        Arc::clone(&self.tracker)
    }

    /// Returns `true` if the upstream Wayland portal node / shared window ended on its own.
    pub fn is_source_ended(&self) -> bool {
        self.tracker.is_ended()
    }

    pub fn stop(&mut self) {
        self.tracker.mark_stopped();
        let _ = self.quit_tx.send(());
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PipeWireVideoCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Maximum number of PipeWire DMA-BUF buffers checked out asynchronously to the GPU VPP blit
/// worker at once (out of `3..=8` negotiated buffers) so GNOME Mutter always has free buffers
/// while PipeWire's real-time `.process()` callback returns immediately in `< 20 us` (`0` XRUNs).
const MAX_IN_FLIGHT_DMABUFS: usize = 2;

/// Bounded wait when PipeWire tears down or reallocates a buffer (`remove_buffer` / format reset /
/// shutdown) to ensure GPU VPP `vaSyncSurface` finishes before the compositor frees the DMA-BUF.
const BUFFER_TEARDOWN_SYNC_TIMEOUT: Duration = Duration::from_millis(100);

/// RAII guard for a raw `pw_buffer` dequeued via `Stream::dequeue_raw_buffer()`.
///
/// Automatically queues the buffer back to PipeWire on `Drop` unless ownership is transferred to
/// the asynchronous VPP blit return channel via [`Self::into_raw_addr`].
struct RawPwBufferGuard<'a> {
    stream: &'a pw::stream::Stream,
    ptr: *mut pw::sys::pw_buffer,
}

impl<'a> RawPwBufferGuard<'a> {
    #[inline]
    fn new(stream: &'a pw::stream::Stream, ptr: *mut pw::sys::pw_buffer) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { stream, ptr })
        }
    }

    #[inline]
    fn addr(&self) -> usize {
        self.ptr as usize
    }

    #[inline]
    fn meta_header(&self) -> Option<(i64, u32)> {
        // SAFETY: `self.ptr` is a non-null `pw_buffer` exclusively checked out from `self.stream`
        // on the PipeWire mainloop thread and remains valid while owned by this guard.
        let spa_buf = unsafe { (*self.ptr).buffer };
        if spa_buf.is_null() {
            return None;
        }
        // SAFETY: `spa_buf` was checked non-null and points to PipeWire's initialized `spa_buffer`.
        let n_metas = unsafe { (*spa_buf).n_metas };
        if n_metas == 0 {
            return None;
        }
        // SAFETY: `spa_buf` is a valid `spa_buffer`; `spa_buffer_find_meta_data` returns either
        // NULL or a pointer to at least `size_of::<spa_meta_header>()` initialized metadata bytes.
        let meta_ptr = unsafe {
            spa_sys::spa_buffer_find_meta_data(
                spa_buf,
                spa_sys::SPA_META_Header,
                std::mem::size_of::<spa_sys::spa_meta_header>(),
            )
        };
        if meta_ptr.is_null() {
            None
        } else {
            // SAFETY: `meta_ptr` is non-null and points to a valid `spa_meta_header` inside `spa_buf`.
            let header = unsafe { &*(meta_ptr.cast::<spa_sys::spa_meta_header>()) };
            Some((header.pts, header.flags))
        }
    }

    #[inline]
    fn datas(&self) -> &[spa::buffer::Data] {
        // SAFETY: `self.ptr` is a non-null `pw_buffer` exclusively checked out from `self.stream`.
        let spa_buf = unsafe { (*self.ptr).buffer };
        if spa_buf.is_null() {
            return &[];
        }
        // SAFETY: `spa_buf` was checked non-null and points to PipeWire's initialized `spa_buffer`.
        let n_datas = unsafe { (*spa_buf).n_datas } as usize;
        // SAFETY: `spa_buf` was checked non-null and points to PipeWire's initialized `spa_buffer`.
        let datas_ptr = unsafe { (*spa_buf).datas };
        if n_datas == 0 || datas_ptr.is_null() {
            return &[];
        }
        // SAFETY: `datas_ptr` is non-null with `n_datas` initialized `spa_data` entries,
        // `spa::buffer::Data` is layout-compatible (`#[repr(transparent)]`) with `spa_sys::spa_data`,
        // and the returned slice lifetime is bounded by `&self` while this buffer is dequeued.
        unsafe { std::slice::from_raw_parts(datas_ptr.cast::<spa::buffer::Data>(), n_datas) }
    }

    #[inline]
    fn datas_mut(&mut self) -> &mut [spa::buffer::Data] {
        // SAFETY: `self.ptr` is a non-null `pw_buffer` exclusively checked out from `self.stream`.
        let spa_buf = unsafe { (*self.ptr).buffer };
        if spa_buf.is_null() {
            return &mut [];
        }
        // SAFETY: `spa_buf` was checked non-null and points to PipeWire's initialized `spa_buffer`.
        let n_datas = unsafe { (*spa_buf).n_datas } as usize;
        // SAFETY: `spa_buf` was checked non-null and points to PipeWire's initialized `spa_buffer`.
        let datas_ptr = unsafe { (*spa_buf).datas };
        if n_datas == 0 || datas_ptr.is_null() {
            return &mut [];
        }
        // SAFETY: `datas_ptr` is non-null with `n_datas` initialized `spa_data` entries,
        // `spa::buffer::Data` is `#[repr(transparent)]` over `spa_sys::spa_data`, and `&mut self`
        // guarantees unique mutable access while this buffer remains dequeued from PipeWire.
        unsafe { std::slice::from_raw_parts_mut(datas_ptr.cast::<spa::buffer::Data>(), n_datas) }
    }

    /// Transfers ownership out of the guard without queueing the buffer back to PipeWire yet.
    #[inline]
    fn into_raw_addr(mut self) -> usize {
        let addr = self.ptr as usize;
        self.ptr = std::ptr::null_mut();
        addr
    }
}

impl Drop for RawPwBufferGuard<'_> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` is a non-null `pw_buffer` still owned by this guard (not
            // transferred via `into_raw_addr`) and is queued back to its originating `stream`
            // on the PipeWire mainloop thread at most once.
            unsafe {
                self.stream.queue_raw_buffer(self.ptr);
            }
        }
    }
}

type InFlightBuffersMap = Rc<RefCell<HashMap<usize, (u64, Arc<BlitCompletionSignal>)>>>;

struct VideoStreamState {
    width: u32,
    height: u32,
    default_size: (u32, u32),
    pixel_format: PixelFormat,
    drm_fourcc: u32,
    drm_modifier: u64,
    is_dmabuf: bool,
    prefer_dmabuf: bool,
    was_streaming: bool,
    sequence: u64,
    last_pts_ns: u64,
    source_generation: u64,
    max_fps: u32,
    pacer: FramePacer,
    next_blit_token: u64,
    preferred_modifiers: Vec<u64>,
    clock_base: Arc<MonotonicClockBase>,
    frame_tx: mpsc::SyncSender<CapturedVideoEnvelope>,
    buf_return_tx: pw::channel::Sender<(usize, u64)>,
    live_buffers: Rc<RefCell<HashSet<usize>>>,
    in_flight_buffers: InFlightBuffersMap,
    tracker: Arc<SourceEndedTracker>,
    format_cleared_since: Rc<Cell<Option<Instant>>>,
}

#[allow(clippy::too_many_arguments)]
fn run_pw_video_loop(
    portal_fd: OwnedFd,
    pw_node_id: u32,
    default_size: (u32, u32),
    max_fps: u32,
    prefer_dmabuf: bool,
    clock_base: Arc<MonotonicClockBase>,
    frame_tx: mpsc::SyncSender<CapturedVideoEnvelope>,
    source_generation: u64,
    quit_rx: pw::channel::Receiver<()>,
    tracker: Arc<SourceEndedTracker>,
    ready_tx: &mut Option<mpsc::SyncSender<Result<(), CoreError>>>,
) -> Result<(), CoreError> {
    let default_size = sanitize_default_size(default_size);
    let max_fps = sanitize_max_fps(max_fps);

    let mainloop = pw::main_loop::MainLoopRc::new(None)
        .map_err(|e| CoreError::Capture(format!("PipeWire MainLoop::new failed: {e}")))?;
    let context = pw::context::ContextRc::new(&mainloop, None)
        .map_err(|e| CoreError::Capture(format!("PipeWire Context::new failed: {e}")))?;
    let core = context
        .connect_fd_rc(portal_fd, None)
        .map_err(|e| CoreError::Capture(format!("PipeWire connect_fd(portal_fd) failed: {e}")))?;

    // Watch the portal PipeWire registry for `pw_node_id` presence and removal:
    // - `global_remove(pw_node_id)` fires in <1 ms when the user closes a shared window in GNOME
    //   Mutter or clicks Stop Sharing.
    // - `init_sync_seq` catches the micro-race where `pw_node_id` vanished before `get_registry_rc`.
    let registry = core
        .get_registry_rc()
        .map_err(|e| CoreError::Capture(format!("PipeWire video get_registry_rc failed: {e}")))?;
    let saw_target_node = Rc::new(Cell::new(false));
    let saw_target_global = Rc::clone(&saw_target_node);
    let reg_tracker = Arc::clone(&tracker);
    let _reg_listener = registry
        .add_listener_local()
        .global(move |global| {
            if global.id == pw_node_id {
                saw_target_global.set(true);
            }
        })
        .global_remove(move |id| {
            if id == pw_node_id {
                reg_tracker.signal();
            }
        })
        .register();

    let init_sync_seq = core.sync(0).ok();
    let saw_target_done = Rc::clone(&saw_target_node);
    let core_done_tracker = Arc::clone(&tracker);
    let core_err_tracker = Arc::clone(&tracker);
    let _core_listener = core
        .add_listener_local()
        .done(move |id, seq| {
            if id == pw::core::PW_ID_CORE && Some(seq) == init_sync_seq && !saw_target_done.get() {
                core_done_tracker.signal();
            }
        })
        .error(move |id, _seq, res, message| {
            if id == pw_node_id
                || (id == pw::core::PW_ID_CORE
                    && (res == -libc::EPIPE || res == -libc::ECONNRESET))
            {
                eprintln!(
                    "[ThrowBeam][pw-video] PipeWire core error on object {id} (res={res}): {message}"
                );
                core_err_tracker.signal();
            }
        })
        .register();

    let format_cleared_since: Rc<Cell<Option<Instant>>> = Rc::new(Cell::new(None));

    let stream_props = properties! {
        *pw::keys::MEDIA_TYPE => "Video",
        *pw::keys::MEDIA_CATEGORY => "Capture",
        *pw::keys::MEDIA_ROLE => "Screen",
        *pw::keys::APP_NAME => "ThrowBeam",
        *pw::keys::NODE_NAME => "throwbeam-video-capture",
        *pw::keys::NODE_DESCRIPTION => "ThrowBeam Screen Mirroring",
        *pw::keys::NODE_DONT_RECONNECT => "true",
    };

    let stream =
        pw::stream::StreamRc::new(core.clone(), "ThrowBeam Screen Mirroring", stream_props)
            .map_err(|e| CoreError::Capture(format!("PipeWire video Stream::new failed: {e}")))?;

    let (buf_return_tx, buf_return_rx) = pw::channel::channel::<(usize, u64)>();
    let live_buffers: Rc<RefCell<HashSet<usize>>> = Rc::new(RefCell::new(HashSet::new()));
    let in_flight_buffers: InFlightBuffersMap = Rc::new(RefCell::new(HashMap::new()));

    let preferred_modifiers = preferred_render_node_drm_modifiers();
    let user_data = VideoStreamState {
        width: 0,
        height: 0,
        default_size,
        pixel_format: PixelFormat::Bgra8888,
        drm_fourcc: DRM_FORMAT_XRGB8888,
        drm_modifier: DRM_FORMAT_MOD_LINEAR,
        is_dmabuf: false,
        prefer_dmabuf,
        was_streaming: false,
        sequence: 0,
        last_pts_ns: 0,
        source_generation,
        max_fps,
        pacer: FramePacer::new(max_fps),
        next_blit_token: 1,
        preferred_modifiers: preferred_modifiers.clone(),
        clock_base,
        frame_tx,
        buf_return_tx,
        live_buffers: Rc::clone(&live_buffers),
        in_flight_buffers: Rc::clone(&in_flight_buffers),
        tracker: Arc::clone(&tracker),
        format_cleared_since: Rc::clone(&format_cleared_since),
    };

    let _listener = stream
        .add_local_listener_with_user_data(user_data)
        .add_buffer(|_stream, state, buffer| {
            if !buffer.is_null() {
                state.live_buffers.borrow_mut().insert(buffer as usize);
            }
        })
        .remove_buffer(|_stream, state, buffer| {
            let addr = buffer as usize;
            state.live_buffers.borrow_mut().remove(&addr);
            let pending_sig = state.in_flight_buffers.borrow_mut().remove(&addr);
            if let Some((_, sig)) = pending_sig {
                sig.wait_timeout(BUFFER_TEARDOWN_SYNC_TIMEOUT);
            }
        })
        .state_changed(|_stream, state, _old, new_state| match new_state {
            pw::stream::StreamState::Streaming => {
                state.was_streaming = true;
                state.format_cleared_since.set(None);
            }
            pw::stream::StreamState::Error(msg) => {
                eprintln!("[ThrowBeam][pw-video] PipeWire stream entered error state: {msg}");
                state.tracker.signal();
            }
            pw::stream::StreamState::Unconnected if state.was_streaming => {
                state.tracker.signal();
            }
            _ => {}
        })
        .param_changed(|stream, state, id, param| {
            let Some(pod) = param else {
                if id == ParamType::Format.as_raw() && state.was_streaming {
                    let pending: Vec<Arc<BlitCompletionSignal>> = state
                        .in_flight_buffers
                        .borrow_mut()
                        .drain()
                        .map(|(_, (_, sig))| sig)
                        .collect();
                    for sig in pending {
                        sig.wait_timeout(BUFFER_TEARDOWN_SYNC_TIMEOUT);
                    }
                    state.width = 0;
                    state.height = 0;
                    state.pacer.reset();
                    // Re-advertise full candidate modifiers + capped/permissive fps ladder so a
                    // window resize / maximize switching DRM modifiers renegotiates immediately,
                    // and start the grace deadline in case the upstream source disconnected.
                    if let Ok(re_pods) = build_initial_enum_format_pods(
                        state.default_size,
                        state.max_fps,
                        state.prefer_dmabuf,
                        &state.preferred_modifiers,
                    ) {
                        let mut re_params: Vec<&Pod> =
                            re_pods.iter().filter_map(|b| Pod::from_bytes(b)).collect();
                        if !re_params.is_empty() {
                            let _ = stream.update_params(&mut re_params);
                        }
                    }
                    state.format_cleared_since.set(Some(Instant::now()));
                }
                return;
            };
            if id != ParamType::Format.as_raw() {
                return;
            }
            state.format_cleared_since.set(None);
            let Ok((media_type, media_subtype)) = parse_format(pod) else {
                return;
            };
            if media_type != MediaType::Video || media_subtype != MediaSubtype::Raw {
                return;
            }

            let mut info = VideoInfoRaw::new();
            if info.parse(pod).is_err() {
                return;
            }

            let Some((pix_fmt, drm_fourcc)) = spa_video_format_to_throwbeam(info.format()) else {
                return;
            };

            let (has_mod_prop, needs_fixation, offered_mods) = inspect_modifier_prop(pod);
            if has_mod_prop && needs_fixation {
                // Complete compositor modifier fixation: pick highest-priority supported explicit
                // modifier, or fall back cleanly to SHM/MemFd when none match.
                let chosen = if state.prefer_dmabuf {
                    select_fixated_modifier(&state.preferred_modifiers, &offered_mods)
                } else {
                    None
                };

                if let Ok(fix_pods) = build_fixated_enum_format_pods(
                    state.default_size,
                    state.max_fps,
                    chosen,
                    info.format(),
                ) {
                    let mut params: Vec<&Pod> =
                        fix_pods.iter().filter_map(|b| Pod::from_bytes(b)).collect();
                    if !params.is_empty() {
                        let _ = stream.update_params(&mut params);
                    }
                }
                return;
            }

            if info.size().width == 0 || info.size().height == 0 {
                return;
            }

            state.width = info.size().width;
            state.height = info.size().height;
            state.pixel_format = pix_fmt;
            state.drm_fourcc = drm_fourcc;
            state.is_dmabuf =
                state.prefer_dmabuf && has_mod_prop && info.modifier() != DRM_FORMAT_MOD_INVALID;
            state.drm_modifier = if state.is_dmabuf {
                info.modifier()
            } else {
                DRM_FORMAT_MOD_LINEAR
            };

            if let (Ok(buf_bytes), Ok(meta_bytes)) = (
                build_video_buffers_param_pod(state.is_dmabuf),
                build_video_meta_header_pod(),
            ) {
                if let (Some(bpod), Some(mpod)) =
                    (Pod::from_bytes(&buf_bytes), Pod::from_bytes(&meta_bytes))
                {
                    let mut params = [bpod, mpod];
                    let _ = stream.update_params(&mut params);
                }
            }
        })
        .process(|stream, state| {
            if !state.tracker.is_running() || state.tracker.is_ended() {
                return;
            }
            // Drain to newest raw buffer; immediately re-queue any superseded buffers in <1 us.
            // SAFETY: Called inside `stream`'s `.process()` callback on the PipeWire mainloop
            // thread; `dequeue_raw_buffer` returns either NULL or a valid checked-out `pw_buffer`.
            let mut latest_raw = unsafe { stream.dequeue_raw_buffer() };
            while !latest_raw.is_null() {
                // SAFETY: Still inside `stream`'s `.process()` callback on the mainloop thread.
                let newer = unsafe { stream.dequeue_raw_buffer() };
                if newer.is_null() {
                    break;
                }
                // SAFETY: `latest_raw` is a non-null buffer just dequeued from `stream` and not
                // yet wrapped or returned, so queueing it returns ownership to PipeWire once.
                unsafe { stream.queue_raw_buffer(latest_raw) };
                latest_raw = newer;
            }
            let Some(mut pw_buf) = RawPwBufferGuard::new(stream, latest_raw) else {
                return;
            };
            if state.width == 0 || state.height == 0 {
                return;
            }

            let meta_pts = match pw_buf.meta_header() {
                Some((_, flags)) if (flags & spa_sys::SPA_META_HEADER_FLAG_CORRUPTED) != 0 => {
                    return;
                }
                Some((pts, _)) => Some(pts),
                None => None,
            };
            let pts_ns = state
                .clock_base
                .stamp_video_pts(meta_pts, &mut state.last_pts_ns);

            // Enforce target frame-rate ceiling (`30 fps` for `1080p30`, `60 fps` for `1080p60` /
            // `720p60`) before duplicating DMA-BUF fds or copying SHM memory.
            if !state.pacer.should_accept(pts_ns) {
                return;
            }

            let first_type = {
                let datas = pw_buf.datas();
                if datas.is_empty() {
                    return;
                }
                datas[0].type_()
            };

            if first_type == DataType::DmaBuf {
                if !state.prefer_dmabuf {
                    return;
                }
                // Keep at most MAX_IN_FLIGHT_DMABUFS checked out asynchronously so the compositor
                // always has free buffers AND `.process()` NEVER blocks waiting on VA-API encode!
                if state.in_flight_buffers.borrow().len() >= MAX_IN_FLIGHT_DMABUFS {
                    return;
                }

                // CRITICAL GNOME Mutter rule: do NOT reject chunk.size() == 0 on SPA_DATA_DmaBuf!
                // Check SPA_CHUNK_FLAG_CORRUPTED instead, validating all planes before dup()ing fds.
                let mut plane_count = 0usize;
                for d in pw_buf.datas().iter().take(4) {
                    if d.type_() != DataType::DmaBuf {
                        continue;
                    }
                    if d.chunk().flags().contains(ChunkFlags::CORRUPTED) || d.fd() < 0 {
                        return;
                    }
                    plane_count += 1;
                }
                if plane_count == 0 {
                    return;
                }

                let mut planes = Vec::with_capacity(plane_count);
                let fallback_stride = default_stride_for_format(state.pixel_format, state.width);
                for d in pw_buf.datas().iter().take(4) {
                    if d.type_() != DataType::DmaBuf {
                        continue;
                    }
                    let Ok(duped_fd) = dup_fd_cloexec(d.fd()) else {
                        return;
                    };
                    let chunk = d.chunk();
                    let stride = if chunk.stride() > 0 {
                        chunk.stride() as u32
                    } else {
                        fallback_stride
                    };
                    planes.push(DmaBufPlane {
                        fd: duped_fd,
                        offset: chunk.offset(),
                        stride,
                        size: chunk.size(),
                    });
                }

                let seq = state.sequence;
                state.sequence = state.sequence.saturating_add(1);
                let raw_addr = pw_buf.addr();
                let blit_token = state.next_blit_token;
                state.next_blit_token = state.next_blit_token.wrapping_add(1).max(1);
                let return_tx = state.buf_return_tx.clone();
                let blit_signal = BlitCompletionSignal::with_on_done(move || {
                    let _ = return_tx.send((raw_addr, blit_token));
                });
                let env = CapturedVideoEnvelope {
                    frame: CapturedVideoFrame {
                        sequence: seq,
                        width: state.width,
                        height: state.height,
                        pts_ns,
                        pixel_format: state.pixel_format,
                        buffer: VideoInputBuffer::DmaBuf {
                            drm_fourcc: state.drm_fourcc,
                            drm_modifier: state.drm_modifier,
                            planes,
                        },
                    },
                    source_generation: state.source_generation,
                    blit_done: Some(Arc::clone(&blit_signal)),
                };

                state
                    .in_flight_buffers
                    .borrow_mut()
                    .insert(raw_addr, (blit_token, blit_signal));
                if state.frame_tx.try_send(env).is_ok() {
                    // Ownership transferred: PipeWire mainloop will re-queue this raw buffer as
                    // soon as `vaSyncSurface(VPP)` invokes `blit_signal.notify_done()`.
                    state.pacer.record_forwarded(pts_ns);
                    let _ = pw_buf.into_raw_addr();
                } else {
                    // Encoder channel saturated: cancel async tracking and let `pw_buf` drop to
                    // re-queue immediately on the PipeWire thread.
                    state.in_flight_buffers.borrow_mut().remove(&raw_addr);
                }
            } else if first_type == DataType::MemFd || first_type == DataType::MemPtr {
                // Enforce chunk.size() > 0 strictly on MemFd / MemPtr
                let datas = pw_buf.datas_mut();
                let chunk_flags = datas[0].chunk().flags();
                let chunk_size = datas[0].chunk().size() as usize;
                let chunk_offset = datas[0].chunk().offset() as usize;
                let chunk_stride = datas[0].chunk().stride();
                if chunk_flags.contains(ChunkFlags::CORRUPTED) || chunk_size == 0 {
                    return;
                }
                let Some(chunk_end) = chunk_offset.checked_add(chunk_size) else {
                    return;
                };
                let stride = if chunk_stride > 0 {
                    chunk_stride as u32
                } else {
                    default_stride_for_format(state.pixel_format, state.width)
                };

                let (data, out_stride) = if state.pixel_format == PixelFormat::Nv12
                    && datas.len() >= 2
                    && matches!(datas[1].type_(), DataType::MemFd | DataType::MemPtr)
                    && datas[1].chunk().size() > 0
                {
                    let uv_flags = datas[1].chunk().flags();
                    let uv_size = datas[1].chunk().size() as usize;
                    let uv_offset = datas[1].chunk().offset() as usize;
                    let uv_stride = if datas[1].chunk().stride() > 0 {
                        datas[1].chunk().stride() as u32
                    } else {
                        stride
                    };
                    if uv_flags.contains(ChunkFlags::CORRUPTED) {
                        return;
                    }
                    let Some(uv_end) = uv_offset.checked_add(uv_size) else {
                        return;
                    };
                    let (p0, p1) = datas.split_at_mut(1);
                    let Some(raw_y) = p0[0].data() else {
                        return;
                    };
                    let Some(raw_uv) = p1[0].data() else {
                        return;
                    };
                    if chunk_end > raw_y.len() || uv_end > raw_uv.len() {
                        return;
                    }
                    pack_nv12_two_plane_system_memory(
                        state.width,
                        state.height,
                        &raw_y[chunk_offset..chunk_end],
                        stride,
                        &raw_uv[uv_offset..uv_end],
                        uv_stride,
                    )
                } else {
                    let Some(raw) = datas[0].data() else {
                        return;
                    };
                    if chunk_end > raw.len() {
                        return;
                    }
                    (raw[chunk_offset..chunk_end].to_vec(), stride)
                };

                let seq = state.sequence;
                state.sequence = state.sequence.saturating_add(1);
                let env = CapturedVideoEnvelope {
                    frame: CapturedVideoFrame {
                        sequence: seq,
                        width: state.width,
                        height: state.height,
                        pts_ns,
                        pixel_format: state.pixel_format,
                        buffer: VideoInputBuffer::SystemMemory {
                            data,
                            stride: out_stride,
                        },
                    },
                    source_generation: state.source_generation,
                    blit_done: None,
                };
                if state.frame_tx.try_send(env).is_ok() {
                    state.pacer.record_forwarded(pts_ns);
                }
            }
        })
        .register()
        .map_err(|e| {
            CoreError::Capture(format!("failed to register PipeWire video listener: {e}"))
        })?;

    // Advertise prioritized EnumFormat pods:
    // - When DMA-BUF is preferred: [dmabuf_capped, dmabuf_permissive, shm_capped, shm_permissive]
    // - Software fallback (OpenH264 / libx264): [shm_capped, shm_permissive]
    let initial_pods =
        build_initial_enum_format_pods(default_size, max_fps, prefer_dmabuf, &preferred_modifiers)?;
    let mut params: Vec<&Pod> = initial_pods
        .iter()
        .filter_map(|b| Pod::from_bytes(b))
        .collect();

    let connect_res = stream
        .connect(
            Direction::Input,
            Some(pw_node_id),
            pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut params,
        )
        .map_err(|e| CoreError::Capture(format!("PipeWire video stream.connect failed: {e}")));

    match connect_res {
        Ok(()) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Ok(()));
            }
        }
        Err(e) => {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(e.clone()));
            }
            return Err(e);
        }
    }

    let timer_cleared_since = Rc::clone(&format_cleared_since);
    let timer_tracker = Arc::clone(&tracker);
    let format_eof_timer = mainloop.loop_().add_timer(move |_expirations| {
        if let Some(since) = timer_cleared_since.get() {
            if since.elapsed() >= FORMAT_CLEARED_EOF_GRACE {
                timer_cleared_since.set(None);
                timer_tracker.signal();
            }
        }
    });
    let _ = format_eof_timer.update_timer(
        Some(Duration::from_millis(100)),
        Some(Duration::from_millis(100)),
    );

    let ret_stream = stream.downgrade();
    let ret_live = Rc::clone(&live_buffers);
    let ret_in_flight = Rc::clone(&in_flight_buffers);
    let _buf_return_attached = buf_return_rx.attach(mainloop.loop_(), move |(addr, token)| {
        let should_queue = {
            let mut map = ret_in_flight.borrow_mut();
            if map.get(&addr).is_some_and(|(tok, _)| *tok == token) {
                map.remove(&addr);
                true
            } else {
                false
            }
        };
        if should_queue && ret_live.borrow().contains(&addr) {
            if let Some(s) = ret_stream.upgrade() {
                // SAFETY: `addr` originated as a dequeued `*mut pw_buffer` from `s`, matched its
                // unique monotonic `token` in `in_flight_buffers` (preventing ABA reuse races and
                // guaranteeing at-most-once return after GPU VPP sync), is still present in
                // `live_buffers` (not reclaimed by `remove_buffer`), and runs on `s`'s PipeWire
                // mainloop thread.
                unsafe {
                    s.queue_raw_buffer(addr as *mut pw::sys::pw_buffer);
                }
            }
        }
    });

    let loop_weak = mainloop.downgrade();
    let _quit_attached = quit_rx.attach(mainloop.loop_(), move |_| {
        if let Some(ml) = loop_weak.upgrade() {
            ml.quit();
        }
    });

    mainloop.run();

    // Wait for any remaining GPU VPP blits before tearing down the PipeWire stream so the
    // compositor never reclaims a DMA-BUF while VA-API is still sampling it.
    let trailing: Vec<Arc<BlitCompletionSignal>> = in_flight_buffers
        .borrow_mut()
        .drain()
        .map(|(_, (_, sig))| sig)
        .collect();
    for sig in trailing {
        sig.wait_timeout(BUFFER_TEARDOWN_SYNC_TIMEOUT);
    }

    // Tear down loop sources, listeners, and stream link in deterministic reverse order before
    // dropping `core`, `context`, and `mainloop`.
    tracker.mark_stopped();
    drop(_quit_attached);
    drop(_buf_return_attached);
    drop(format_eof_timer);
    drop(_listener);
    let _ = stream.disconnect();
    drop(stream);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn test_two_pod_enum_format_serialization_and_modifier_fixation_detection() {
        let mods = preferred_render_node_drm_modifiers();
        let pod1_bytes = build_video_enum_format_pod((1920, 1080), 60, Some(&mods), false, None)
            .expect("serialize DMA-BUF pod");
        let pod2_bytes = build_video_enum_format_pod((1920, 1080), 60, None, false, None)
            .expect("serialize MemFd pod");

        let pod1 = Pod::from_bytes(&pod1_bytes).expect("valid pod1");
        let (has_mod, needs_fix, parsed_mods) = inspect_modifier_prop(pod1);
        assert!(has_mod);
        assert!(needs_fix);
        assert!(parsed_mods.contains(&DRM_FORMAT_MOD_LINEAR));

        let pod2 = Pod::from_bytes(&pod2_bytes).expect("valid pod2");
        let (has_mod2, needs_fix2, _) = inspect_modifier_prop(pod2);
        assert!(!has_mod2);
        assert!(!needs_fix2);

        // Fixated pod should carry MANDATORY without DONT_FIXATE
        let fixated_bytes = build_video_enum_format_pod(
            (1920, 1080),
            60,
            Some(&[DRM_FORMAT_MOD_LINEAR]),
            true,
            Some(VideoFormat::BGRx),
        )
        .expect("serialize fixated pod");
        let fix_pod = Pod::from_bytes(&fixated_bytes).expect("valid fixated pod");
        let (has_mod3, needs_fix3, parsed_fix) = inspect_modifier_prop(fix_pod);
        assert!(has_mod3);
        assert!(!needs_fix3);
        assert_eq!(parsed_fix, vec![DRM_FORMAT_MOD_LINEAR]);
    }

    #[test]
    fn test_dup_fd_cloexec_duplicates_independently() {
        let mut fds = [-1i32; 2];
        // SAFETY: `fds` is a valid mutable 2-element `[c_int; 2]` buffer for `pipe(2)`.
        let pipe_rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert_eq!(pipe_rc, 0);
        // SAFETY: `pipe(2)` succeeded and returned `fds[0]` owned exclusively by this test.
        let read_orig = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: `pipe(2)` succeeded and returned `fds[1]` owned exclusively by this test.
        let write_orig = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let duped = dup_fd_cloexec(fds[0]).expect("dup_fd_cloexec");
        assert_ne!(std::os::fd::AsRawFd::as_raw_fd(&duped), fds[0]);
        // SAFETY: `duped` is a live `OwnedFd`; `F_GETFD` queries descriptor flags without extra args.
        let flags = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&duped), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);

        drop(duped);
        // Original read_orig must still be open and valid!
        // SAFETY: `read_orig` is still live and owned by this test; `F_GETFD` queries its flags.
        let orig_flags =
            unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&read_orig), libc::F_GETFD) };
        assert!(orig_flags >= 0);
        drop(read_orig);
        drop(write_orig);
    }

    #[tokio::test]
    async fn test_source_ended_tracker_notifies_once_and_stores_permit() {
        let notify = Arc::new(tokio::sync::Notify::new());
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let hc = Arc::clone(&hook_calls);
        let tracker = SourceEndedTracker::new(
            Some(Arc::clone(&notify)),
            Some(Arc::new(move || {
                hc.fetch_add(1, Ordering::SeqCst);
            })),
        );

        assert!(!tracker.is_ended());
        // Signal BEFORE `.notified()` is polled: `notify_one()` must store a permit so the
        // subsequent `.notified().await` wakes immediately instead of hanging!
        assert!(tracker.signal());
        assert!(!tracker.signal()); // idempotent across PipeWire + D-Bus duplicate signals
        assert!(tracker.is_ended());
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);

        tokio::time::timeout(Duration::from_millis(50), notify.notified())
            .await
            .expect("stored notify_one permit must wake consumer immediately");
    }

    #[test]
    fn test_source_ended_tracker_ignores_signals_after_stop() {
        let notify = Arc::new(tokio::sync::Notify::new());
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let hc = Arc::clone(&hook_calls);
        let tracker = SourceEndedTracker::new(
            Some(notify),
            Some(Arc::new(move || {
                hc.fetch_add(1, Ordering::SeqCst);
            })),
        );

        tracker.mark_stopped();
        assert!(!tracker.signal());
        assert!(!tracker.is_ended());
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_blit_completion_signal_fast_path_and_exclusive_reuse() {
        let mut reusable = BlitCompletionSignal::new();
        let worker_ref = Arc::clone(&reusable);
        assert!(Arc::get_mut(&mut reusable).is_none());

        worker_ref.notify_done();
        drop(worker_ref);
        reusable.wait_timeout(Duration::from_millis(1));

        // Exclusive owner can reset and reuse the same Arc allocation cleanly
        let sig_mut = Arc::get_mut(&mut reusable).expect("exclusive Arc owner");
        sig_mut.reset_exclusive();

        let worker_ref2 = Arc::clone(&reusable);
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(5));
            worker_ref2.notify_done();
        });
        reusable.wait_timeout(Duration::from_secs(1));
        t.join().expect("join worker");
        assert!(reusable.done_fast.load(Ordering::Acquire));
    }

    #[test]
    fn test_blit_completion_signal_on_done_fires_once_on_notify_and_on_drop() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&calls);
        let sig = BlitCompletionSignal::with_on_done(move || {
            c1.fetch_add(1, Ordering::SeqCst);
        });
        sig.notify_done();
        sig.notify_done();
        drop(sig);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "on_done must fire exactly once even across duplicate notify_done + Drop"
        );

        let drop_calls = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&drop_calls);
        {
            let _unnotified = BlitCompletionSignal::with_on_done(move || {
                c2.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(
            drop_calls.load(Ordering::SeqCst),
            1,
            "dropping an unnotified BlitCompletionSignal must still release the PipeWire buffer"
        );
    }

    fn deserialize_pod_object(bytes: &[u8]) -> Object {
        let (_, value) = spa::pod::deserialize::PodDeserializer::deserialize_any_from(bytes)
            .expect("deserialize SPA pod");
        match value {
            Value::Object(obj) => obj,
            other => panic!("expected SPA Object pod, got {other:?}"),
        }
    }

    fn prop_by_key(obj: &Object, key: u32) -> &Property {
        obj.properties
            .iter()
            .find(|p| p.key == key)
            .expect("expected SPA property")
    }

    #[test]
    fn test_quality_presets_enum_format_negotiation_1080p60_1080p30_and_720p60() {
        let mods = preferred_render_node_drm_modifiers();
        let presets = [
            ("1080p60", (1920u32, 1080u32), 60u32),
            ("1080p30", (1920u32, 1080u32), 30u32),
            ("720p60", (1280u32, 720u32), 60u32),
        ];

        for (label, (w, h), fps) in presets {
            let dmabuf_pods =
                build_initial_enum_format_pods((w, h), fps, true, &mods).expect("dmabuf ladder");
            assert_eq!(
                dmabuf_pods.len(),
                4,
                "{label}: expected [dmabuf_capped, dmabuf_permissive, shm_capped, shm_permissive]"
            );

            // Pod 0 (DMA-BUF capped) & Pod 1 (DMA-BUF permissive) carry modifier DONT_FIXATE
            // ahead of SHM fallback pods 2 & 3.
            for (idx, expected_dmabuf, expected_cap_fps) in [
                (0usize, true, fps),
                (1usize, true, PERMISSIVE_MAX_CAPTURE_FPS),
                (2usize, false, fps),
                (3usize, false, PERMISSIVE_MAX_CAPTURE_FPS),
            ] {
                let pod = Pod::from_bytes(&dmabuf_pods[idx]).expect("valid pod");
                let (has_mod, needs_fix, _) = inspect_modifier_prop(pod);
                assert_eq!(
                    has_mod, expected_dmabuf,
                    "{label} pod {idx} modifier presence"
                );
                assert_eq!(needs_fix, expected_dmabuf, "{label} pod {idx} DONT_FIXATE");

                let obj = deserialize_pod_object(&dmabuf_pods[idx]);

                // Size default matches preset canvas, with 8K max covering portrait 4K & 5K displays
                let size_prop = prop_by_key(&obj, spa_sys::SPA_FORMAT_VIDEO_size);
                assert_eq!(
                    size_prop.value,
                    Value::Choice(ChoiceValue::Rectangle(Choice(
                        ChoiceFlags::empty(),
                        ChoiceEnum::Range {
                            default: Rectangle {
                                width: w,
                                height: h
                            },
                            min: Rectangle {
                                width: MIN_CAPTURE_DIMENSION,
                                height: MIN_CAPTURE_DIMENSION,
                            },
                            max: Rectangle {
                                width: MAX_CAPTURE_DIMENSION,
                                height: MAX_CAPTURE_DIMENSION,
                            },
                        },
                    ))),
                    "{label} pod {idx} size range"
                );

                // Both `framerate` and `maxFramerate` carry preset default and capped/permissive max
                let expected_fps_choice = Value::Choice(ChoiceValue::Fraction(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: Fraction { num: fps, denom: 1 },
                        min: Fraction { num: 0, denom: 1 },
                        max: Fraction {
                            num: expected_cap_fps,
                            denom: 1,
                        },
                    },
                )));
                assert_eq!(
                    prop_by_key(&obj, spa_sys::SPA_FORMAT_VIDEO_framerate).value,
                    expected_fps_choice,
                    "{label} pod {idx} framerate"
                );
                assert_eq!(
                    prop_by_key(&obj, spa_sys::SPA_FORMAT_VIDEO_maxFramerate).value,
                    expected_fps_choice,
                    "{label} pod {idx} maxFramerate"
                );
            }

            // Software encoder (`prefer_dmabuf = false`) emits ONLY SHM pods (never DMA-BUF)
            let sw_pods =
                build_initial_enum_format_pods((w, h), fps, false, &mods).expect("shm ladder");
            assert_eq!(sw_pods.len(), 2, "{label}: software path emits 2 SHM pods");
            for b in &sw_pods {
                let (has_mod, _, _) = inspect_modifier_prop(Pod::from_bytes(b).expect("pod"));
                assert!(!has_mod);
            }
        }

        // Zero default_size falls back to 1920x1080 instead of clamping to a 16x16 virtual monitor
        assert_eq!(sanitize_default_size((0, 0)), (1920, 1080));
        assert_eq!(sanitize_default_size((0, 720)), (1920, 1080));
        assert_eq!(sanitize_default_size((1280, 720)), (1280, 720));
    }

    #[test]
    fn test_modifier_fixation_rejects_invalid_and_unknown_modifiers_and_buffers_use_flags_choice() {
        let preferred = preferred_render_node_drm_modifiers();

        // Compositor offering only DRM_FORMAT_MOD_INVALID (implicit modifier) or unknown vendor
        // modifiers without LINEAR must fall back cleanly to SHM instead of fixating INVALID.
        assert_eq!(
            select_fixated_modifier(&preferred, &[DRM_FORMAT_MOD_INVALID]),
            None
        );
        assert_eq!(
            select_fixated_modifier(&preferred, &[0x0300_0000_0000_0001]),
            None
        );

        // AMD / Hyprland / Sway / KWin / niri offering vendor tiles + LINEAR fixates LINEAR.
        assert_eq!(
            select_fixated_modifier(
                &preferred,
                &[
                    0x0200_0000_0000_0001,
                    DRM_FORMAT_MOD_LINEAR,
                    DRM_FORMAT_MOD_INVALID
                ]
            ),
            Some(DRM_FORMAT_MOD_LINEAR)
        );

        // Fallback fixation ladder when chosen_modifier = None emits only SHM pods (unconstrained format)
        let shm_only = build_fixated_enum_format_pods((1280, 720), 60, None, VideoFormat::BGRx)
            .expect("shm fallback pods");
        assert_eq!(shm_only.len(), 2);
        for b in &shm_only {
            let (has_mod, _, _) = inspect_modifier_prop(Pod::from_bytes(b).expect("pod"));
            assert!(!has_mod);
        }

        // Fixated DMA-BUF ladder keeps capped + permissive DMA-BUF ahead of SHM fallback
        let dmabuf_fix = build_fixated_enum_format_pods(
            (1920, 1080),
            30,
            Some(DRM_FORMAT_MOD_LINEAR),
            VideoFormat::BGRx,
        )
        .expect("fixated pods");
        assert_eq!(dmabuf_fix.len(), 4);
        let (h0, f0, m0) = inspect_modifier_prop(Pod::from_bytes(&dmabuf_fix[0]).expect("p0"));
        let (h1, f1, m1) = inspect_modifier_prop(Pod::from_bytes(&dmabuf_fix[1]).expect("p1"));
        assert!(h0 && !f0 && m0 == vec![DRM_FORMAT_MOD_LINEAR]);
        assert!(h1 && !f1 && m1 == vec![DRM_FORMAT_MOD_LINEAR]);

        // SPA_PARAM_BUFFERS_dataType MUST use SPA_CHOICE_Flags so compositors sending single-bit
        // SPA_CHOICE_None (1 << MemFd) intersect cleanly via bitwise AND instead of -EINVAL!
        for use_dmabuf in [true, false] {
            let buf_bytes = build_video_buffers_param_pod(use_dmabuf).expect("buffers pod");
            let obj = deserialize_pod_object(&buf_bytes);
            let dt = prop_by_key(&obj, spa_sys::SPA_PARAM_BUFFERS_dataType);
            let expected_mask = if use_dmabuf {
                1 << DataType::DmaBuf.as_raw()
            } else {
                (1 << DataType::MemFd.as_raw()) | (1 << DataType::MemPtr.as_raw())
            };
            assert_eq!(
                dt.value,
                Value::Choice(ChoiceValue::Int(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Flags {
                        default: expected_mask,
                        flags: Vec::new(),
                    },
                )))
            );
        }
    }

    #[test]
    fn test_frame_pacer_invariants_for_1080p60_1080p30_and_720p60_across_refresh_rates() {
        fn simulate(target_fps: u32, source_hz_milli: u64, duration_secs: u64) -> (u64, u64) {
            let mut pacer = FramePacer::new(target_fps);
            let total_ns = duration_secs * 1_000_000_000u64;
            let mut emitted = 0u64;
            let mut accepted = 0u64;
            loop {
                let t = (emitted * 1_000_000_000_000u64) / source_hz_milli;
                if t >= total_ns {
                    break;
                }
                if pacer.should_accept(t) {
                    pacer.record_forwarded(t);
                    accepted += 1;
                }
                emitted += 1;
            }
            (emitted, accepted)
        }

        // 1080p60 / 720p60 (target 60 fps):
        // - Native 60 Hz & 59.94 Hz: zero spurious frame drops!
        let (e60, a60) = simulate(60, 60_000, 2);
        assert_eq!((e60, a60), (120, 120));
        let (e5994, a5994) = simulate(60, 59_940, 2);
        assert_eq!(a5994, e5994, "59.94Hz->60fps must drop zero frames");
        // - High-refresh 75 Hz, 120 Hz, 144 Hz, 240 Hz monitors paced smoothly to ~60 fps!
        let (_, f75) = simulate(60, 75_000, 2);
        let (_, f120) = simulate(60, 120_000, 2);
        let (_, f144) = simulate(60, 144_000, 2);
        let (_, f240) = simulate(60, 240_000, 2);
        assert!((118..=122).contains(&f75), "75Hz->60fps got {f75}");
        assert_eq!(f120, 120, "120Hz->60fps must be exact 1-of-2 cadence");
        assert!((118..=122).contains(&f144), "144Hz->60fps got {f144}");
        assert_eq!(f240, 120, "240Hz->60fps must be exact 1-of-4 cadence");

        // 1080p30 (target 30 fps):
        // - Native 30 Hz: zero drops
        let (e30, a30) = simulate(30, 30_000, 2);
        assert_eq!((e30, a30), (60, 60));
        // - 60 Hz, 120 Hz, 144 Hz, 240 Hz monitors paced smoothly to exact ~30 fps!
        assert_eq!(
            simulate(30, 60_000, 2).1,
            60,
            "60Hz->30fps must be exact 1-of-2"
        );
        assert_eq!(
            simulate(30, 120_000, 2).1,
            60,
            "120Hz->30fps must be exact 1-of-4"
        );
        let (_, f144_30) = simulate(30, 144_000, 2);
        assert!((58..=62).contains(&f144_30), "144Hz->30fps got {f144_30}");
        assert_eq!(
            simulate(30, 240_000, 2).1,
            60,
            "240Hz->30fps must be exact 1-of-8"
        );

        // Low-VFR damage-driven stream (4 Hz) + static pause re-anchor: every frame accepted
        // immediately, and back-to-back burst after a 2 s static screen is still rate-limited.
        let mut pacer30 = FramePacer::new(30);
        assert!(pacer30.should_accept(0));
        pacer30.record_forwarded(0);
        assert!(pacer30.should_accept(2_000_000_000)); // after 2 s idle pause
        pacer30.record_forwarded(2_000_000_000);
        assert!(
            !pacer30.should_accept(2_005_000_000),
            "5 ms burst right after static-screen resume must be paced out at 30 fps"
        );
        assert!(pacer30.should_accept(2_033_333_333));

        // 60 Hz stream with ±2 ms PipeWire/vsync jitter at 60 fps experiences zero drops.
        let mut pacer60 = FramePacer::new(60);
        let jitters_ns: [i64; 6] = [0, -2_000_000, 1_500_000, -1_800_000, 2_000_000, -500_000];
        for (i, jitter) in jitters_ns.iter().enumerate() {
            let pts = ((i as i64) * 16_666_667 + *jitter).max(0) as u64;
            assert!(
                pacer60.should_accept(pts),
                "frame {i} with jitter {jitter} ns must not be dropped at 60 fps"
            );
            pacer60.record_forwarded(pts);
        }

        // Unforwarded / rejected frames must NOT advance pacer state
        let mut pacer_unforwarded = FramePacer::new(30);
        assert!(pacer_unforwarded.should_accept(0));
        pacer_unforwarded.record_forwarded(0);
        assert!(pacer_unforwarded.should_accept(33_333_333));
        // (simulate try_send rejection: do NOT call record_forwarded)
        assert!(
            pacer_unforwarded.should_accept(34_000_000),
            "next frame after dropped/rejected frame must remain eligible immediately"
        );
    }

    #[test]
    fn test_default_stride_and_two_plane_nv12_system_memory_packing() {
        assert_eq!(default_stride_for_format(PixelFormat::Bgra8888, 1280), 5120);
        assert_eq!(default_stride_for_format(PixelFormat::Rgba8888, 1920), 7680);
        assert_eq!(default_stride_for_format(PixelFormat::Nv12, 1280), 1280);
        assert_eq!(default_stride_for_format(PixelFormat::Nv12, 1920), 1920);

        // 4x4 2-plane NV12 with Y stride = 6 and UV stride = 8 -> packed with unified stride = 6
        let y_plane = [
            10u8, 11, 12, 13, 0, 0, // row 0
            20, 21, 22, 23, 0, 0, // row 1
            30, 31, 32, 33, 0, 0, // row 2
            40, 41, 42, 43, 0, 0, // row 3
        ];
        let uv_plane = [
            100u8, 101, 102, 103, 0, 0, 0, 0, // uv row 0 (stride 8)
            200, 201, 202, 203, 0, 0, 0, 0, // uv row 1 (stride 8)
        ];
        let (packed, stride) = pack_nv12_two_plane_system_memory(4, 4, &y_plane, 6, &uv_plane, 8);
        assert_eq!(stride, 6);
        assert_eq!(packed.len(), 6 * 4 + 6 * 2);
        assert_eq!(&packed[0..24], &y_plane);
        assert_eq!(&packed[24..28], &[100, 101, 102, 103]);
        assert_eq!(&packed[30..34], &[200, 201, 202, 203]);
    }

    #[test]
    fn test_inspect_modifier_prop_handles_unfixated_enum_without_flag_and_non_long_choice() {
        // Multi-modifier ChoiceEnum without DONT_FIXATE still signals `needs_fixation = true`
        let obj_enum = Value::Object(Object {
            type_: SpaTypes::ObjectParamFormat.as_raw(),
            id: ParamType::Format.as_raw(),
            properties: vec![Property {
                key: spa_sys::SPA_FORMAT_VIDEO_modifier,
                flags: PropertyFlags::MANDATORY,
                value: Value::Choice(ChoiceValue::Long(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Enum {
                        default: 0x0100_0000_0000_0009i64,
                        alternatives: vec![0x0100_0000_0000_0009i64, 0],
                    },
                ))),
            }],
        });
        let (cursor, _) =
            PodSerializer::serialize(Cursor::new(Vec::new()), &obj_enum).expect("serialize");
        let bytes = cursor.into_inner();
        let (has_mod, needs_fix, mods) =
            inspect_modifier_prop(Pod::from_bytes(&bytes).expect("pod"));
        assert!(has_mod);
        assert!(needs_fix);
        assert_eq!(mods, vec![0x0100_0000_0000_0009u64, DRM_FORMAT_MOD_LINEAR]);

        // Malformed non-Long 8-byte choice (Double) must never be reinterpreted as i64 modifiers
        let obj_bad_type = Value::Object(Object {
            type_: SpaTypes::ObjectParamFormat.as_raw(),
            id: ParamType::Format.as_raw(),
            properties: vec![Property {
                key: spa_sys::SPA_FORMAT_VIDEO_modifier,
                flags: PropertyFlags::MANDATORY,
                value: Value::Choice(ChoiceValue::Double(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Enum {
                        default: 1.5,
                        alternatives: vec![1.5, 2.5],
                    },
                ))),
            }],
        });
        let (bad_cursor, _) =
            PodSerializer::serialize(Cursor::new(Vec::new()), &obj_bad_type).expect("serialize");
        let bad_bytes = bad_cursor.into_inner();
        let (has_mod_bad, _, mods_bad) =
            inspect_modifier_prop(Pod::from_bytes(&bad_bytes).expect("pod"));
        assert!(has_mod_bad);
        assert!(
            mods_bad.is_empty(),
            "non-Long choice elements must be ignored safely"
        );
    }
}
