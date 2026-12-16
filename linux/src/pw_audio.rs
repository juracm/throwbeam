// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! PipeWire per-application audio isolation and virtual output sink capture.
//!
//! Discovers active `Stream/Output/Audio` playback nodes, matches target applications by name,
//! binary, PID, or Snap/AppArmor security label, routes audio via an ephemeral PipeWire virtual
//! sink (`throwbeam_virtual_sink`), and accumulates `44.1 kHz` / `48 kHz` stereo frames into
//! AirPlay 2 ALAC/PCM quanta with soft-clipping `f32 -> s16le` conversion.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use pipewire as pw;
use pw::link::Link;
use pw::metadata::{Metadata, MetadataListener};
use pw::node::Node;
use pw::properties::properties;
use pw::spa;
use pw::types::ObjectType;
use serde::{Deserialize, Serialize};
use spa::buffer::ChunkFlags;
use spa::param::audio::{AudioFormat as SpaAudioFormat, AudioInfoRaw};
use spa::param::ParamType;
use spa::pod::serialize::PodSerializer;
use spa::pod::{Object, Pod, Property, Value};
use spa::sys as spa_sys;
use spa::utils::{Direction, SpaTypes};
use throwbeam_core::{
    audio_frame_duration_ns, AudioFormat, AudioFrame, AudioIsolationTarget, CoreError,
    ZeroCopyRingBuffer, ALAC_CHANNELS, ALAC_FRAME_SAMPLES, AUDIO_SAMPLE_RATE,
    AUDIO_SAMPLE_RATE_48K, RAW_PCM_FRAME_BYTES,
};

use crate::clock::MonotonicClockBase;

static CAPTURE_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Stable PipeWire `node.name` for ThrowBeam's ephemeral virtual output sink.
///
/// Using a consistent `node.name` allows WirePlumber to remember the user's preferred TV output
/// volume across sessions while `object.linger = "false"` guarantees automatic removal on stop.
pub const THROWBEAM_VIRTUAL_SINK_NAME: &str = "throwbeam_virtual_sink";

/// Active PipeWire `Stream/Output/Audio` playback node discovered from the PipeWire registry.
///
/// Exposed publicly for both `throwbeam-cli --audio-app <name|pid>` resolution and `throwbeam-gui`'s
/// `ksni` tray audio target submenu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipeWireAudioTarget {
    /// Stable PipeWire `object.serial`.
    pub object_serial: u64,
    /// PipeWire registry node ID.
    pub node_id: u32,
    /// Owning application process ID (`application.process.id`), if reported.
    pub pid: Option<u32>,
    /// Friendly application name (`application.name`, falling back to `node.name`).
    pub app_name: String,
    /// Executable binary name (`application.process.binary`), if reported.
    pub binary: Option<String>,
    /// Raw PipeWire `node.name`.
    pub node_name: String,
    /// Snap / AppArmor security label (`pipewire.sec.label`) from node or owning client, if present.
    #[serde(default)]
    pub sec_label: Option<String>,
}

/// Deduplicates active PipeWire playback nodes by case-insensitive `app_name` so multi-tab
/// browsers (e.g., 4 Firefox/Brave/Chromium playback streams) render as a single entry in the
/// tray menu backed by the dynamic per-app linker.
pub fn deduplicate_audio_targets(targets: &[PipeWireAudioTarget]) -> Vec<PipeWireAudioTarget> {
    let mut by_app: BTreeMap<String, PipeWireAudioTarget> = BTreeMap::new();
    for t in targets {
        let key = t.app_name.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        by_app.entry(key).or_insert_with(|| t.clone());
    }
    by_app.into_values().collect()
}

/// Discovers all currently active PipeWire `Stream/Output/Audio` playback nodes (`object.serial`,
/// `pid`, `app_name`, `binary`, `sec_label`) on the host session's PipeWire daemon.
pub fn list_audio_targets() -> Result<Vec<PipeWireAudioTarget>, CoreError> {
    let (tx, rx) = mpsc::sync_channel::<Result<Vec<PipeWireAudioTarget>, CoreError>>(1);
    let handle = thread::Builder::new()
        .name("throwbeam-pw-enum-audio".to_string())
        .spawn(move || {
            pw::init();
            let res = enumerate_audio_targets_blocking();
            let _ = tx.send(res);
        })
        .map_err(|e| CoreError::Capture(format!("failed to spawn pw audio enum thread: {e}")))?;

    let res = match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(r) => r,
        Err(_) => Err(CoreError::Capture(
            "timed out enumerating PipeWire audio playback targets".to_string(),
        )),
    };
    let _ = handle.join();
    res
}

#[derive(Debug, Clone, Default)]
struct ClientMeta {
    sec_label: Option<String>,
    binary: Option<String>,
    pid: Option<u32>,
}

#[derive(Debug, Clone)]
struct RawAudioOutNode {
    object_serial: u64,
    node_id: u32,
    client_id: Option<u32>,
    pid: Option<u32>,
    app_name: String,
    binary: Option<String>,
    node_name: String,
    sec_label: Option<String>,
}

fn enumerate_audio_targets_blocking() -> Result<Vec<PipeWireAudioTarget>, CoreError> {
    let mainloop = pw::main_loop::MainLoopRc::new(None)
        .map_err(|e| CoreError::Capture(format!("PipeWire MainLoop::new failed: {e}")))?;
    let context = pw::context::ContextRc::new(&mainloop, None)
        .map_err(|e| CoreError::Capture(format!("PipeWire Context::new failed: {e}")))?;
    let core = context.connect_rc(None).map_err(|e| {
        CoreError::Capture(format!(
            "PipeWire connect failed (if inside snap, source scripts/dev-env.sh): {e}"
        ))
    })?;
    let registry = core
        .get_registry()
        .map_err(|e| CoreError::Capture(format!("PipeWire get_registry failed: {e}")))?;

    let clients: Rc<RefCell<HashMap<u32, ClientMeta>>> = Rc::new(RefCell::new(HashMap::new()));
    let nodes: Rc<RefCell<Vec<RawAudioOutNode>>> = Rc::new(RefCell::new(Vec::new()));
    let clients_cb = Rc::clone(&clients);
    let nodes_cb = Rc::clone(&nodes);

    let _reg_listener = registry
        .add_listener_local()
        .global(move |global| {
            let Some(props) = global.props else {
                return;
            };
            if global.type_ == ObjectType::Client {
                let meta = ClientMeta {
                    sec_label: props
                        .get("pipewire.sec.label")
                        .filter(|s| !s.is_empty() && *s != "unconfined")
                        .map(String::from),
                    binary: props
                        .get("application.process.binary")
                        .filter(|s| !s.is_empty())
                        .map(String::from),
                    pid: props
                        .get("application.process.id")
                        .or_else(|| props.get("pipewire.sec.pid"))
                        .and_then(|s| s.parse::<u32>().ok()),
                };
                clients_cb.borrow_mut().insert(global.id, meta);
                return;
            }
            if global.type_ != ObjectType::Node {
                return;
            }
            if props.get("media.class") != Some("Stream/Output/Audio") {
                return;
            }
            let Some(serial_str) = props.get("object.serial") else {
                return;
            };
            let Ok(object_serial) = serial_str.parse::<u64>() else {
                return;
            };
            let node_name = props.get("node.name").unwrap_or("unknown-node").to_string();
            let app_name = props
                .get("application.name")
                .filter(|s| !s.is_empty())
                .unwrap_or(&node_name)
                .to_string();
            let binary = props
                .get("application.process.binary")
                .filter(|s| !s.is_empty())
                .map(String::from);
            let pid = props
                .get("application.process.id")
                .and_then(|s| s.parse::<u32>().ok());
            let sec_label = props
                .get("pipewire.sec.label")
                .filter(|s| !s.is_empty() && *s != "unconfined")
                .map(String::from);
            let client_id = props.get("client.id").and_then(|s| s.parse::<u32>().ok());

            nodes_cb.borrow_mut().push(RawAudioOutNode {
                object_serial,
                node_id: global.id,
                client_id,
                pid,
                app_name,
                binary,
                node_name,
                sec_label,
            });
        })
        .register();

    let sync_seq = core
        .sync(0)
        .map_err(|e| CoreError::Capture(format!("PipeWire core.sync failed: {e}")))?;

    let ml_timeout = mainloop.downgrade();
    let timeout_timer = mainloop.loop_().add_timer(move |_| {
        if let Some(ml) = ml_timeout.upgrade() {
            ml.quit();
        }
    });
    let _ = timeout_timer.update_timer(Some(Duration::from_millis(2500)), None);

    let ml_weak = mainloop.downgrade();
    let _core_listener = core
        .add_listener_local()
        .done(move |id, seq| {
            if id == pw::core::PW_ID_CORE && seq == sync_seq {
                if let Some(ml) = ml_weak.upgrade() {
                    ml.quit();
                }
            }
        })
        .register();

    mainloop.run();

    drop(timeout_timer);
    drop(_core_listener);
    drop(_reg_listener);
    drop(registry);

    let client_map = clients.borrow();
    let mut out: Vec<PipeWireAudioTarget> = nodes
        .borrow()
        .iter()
        .map(|n| {
            let cm = n.client_id.and_then(|cid| client_map.get(&cid));
            PipeWireAudioTarget {
                object_serial: n.object_serial,
                node_id: n.node_id,
                pid: n.pid.or_else(|| cm.and_then(|c| c.pid)),
                app_name: n.app_name.clone(),
                binary: n
                    .binary
                    .clone()
                    .or_else(|| cm.and_then(|c| c.binary.clone())),
                node_name: n.node_name.clone(),
                sec_label: n
                    .sec_label
                    .clone()
                    .or_else(|| cm.and_then(|c| c.sec_label.clone())),
            }
        })
        .collect();
    out.sort_by_key(|t| t.object_serial);
    Ok(out)
}

/// Resolves an [`AudioIsolationTarget`] against the discovered PipeWire audio playback targets
/// to obtain a matching `object.serial`.
pub fn resolve_isolation_target_serial(
    target: &AudioIsolationTarget,
    active_targets: &[PipeWireAudioTarget],
) -> Result<Option<u64>, CoreError> {
    match target {
        AudioIsolationTarget::SystemMix { .. } => Ok(None),
        _ => {
            let matcher = AppAudioMatcher::from_target(target);
            if let Some(found) = active_targets.iter().find(|t| matcher.matches_target(t)) {
                return Ok(Some(found.object_serial));
            }
            let available: Vec<String> = active_targets
                .iter()
                .map(|t| {
                    format!(
                        "'{}' (pid={:?}, serial={})",
                        t.app_name, t.pid, t.object_serial
                    )
                })
                .collect();
            Err(CoreError::Capture(format!(
                "no active PipeWire audio stream matched {target:?}; active targets: [{}]",
                available.join(", ")
            )))
        }
    }
}

/// Case-insensitive multi-field matcher for dynamic per-application PipeWire linking.
///
/// Matches across `application.name`, `application.process.binary`, `node.name`,
/// Snap `pipewire.sec.label`, or PID (and optionally exact `node_id` / `object.serial` when
/// no app name was provided).
#[derive(Debug, Clone)]
pub struct AppAudioMatcher {
    match_all: bool,
    pid: Option<u32>,
    node_id_or_serial: Option<u32>,
    name_needle: Option<String>,
}

impl AppAudioMatcher {
    pub fn from_target(target: &AudioIsolationTarget) -> Self {
        match target {
            AudioIsolationTarget::SystemMix { .. } => Self {
                match_all: true,
                pid: None,
                node_id_or_serial: None,
                name_needle: None,
            },
            AudioIsolationTarget::PipeWireNode { node_id, app_name } => Self {
                match_all: false,
                pid: None,
                node_id_or_serial: (*node_id > 0).then_some(*node_id),
                name_needle: app_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase),
            },
            AudioIsolationTarget::ApplicationProcess { pid, binary_name } => Self {
                match_all: false,
                pid: (*pid > 0).then_some(*pid),
                node_id_or_serial: None,
                name_needle: binary_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase),
            },
        }
    }

    pub fn matches_target(&self, t: &PipeWireAudioTarget) -> bool {
        self.matches_fields(
            t.node_id,
            Some(t.object_serial),
            t.pid,
            Some(t.app_name.as_str()),
            t.binary.as_deref(),
            Some(t.node_name.as_str()),
            t.sec_label.as_deref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn matches_fields(
        &self,
        node_id: u32,
        object_serial: Option<u64>,
        pid: Option<u32>,
        app_name: Option<&str>,
        binary: Option<&str>,
        node_name: Option<&str>,
        sec_label: Option<&str>,
    ) -> bool {
        if self.match_all {
            return true;
        }
        if let Some(target_pid) = self.pid {
            if pid == Some(target_pid) {
                return true;
            }
        }
        if let Some(ref needle) = self.name_needle {
            let fields = [app_name, binary, node_name, sec_label];
            for field in fields.into_iter().flatten() {
                let lower = field.to_ascii_lowercase();
                if lower.contains(needle) {
                    return true;
                }
            }
        }
        // Only fall back to exact node_id/serial when no app name matched (or none was given)
        if let Some(id) = self.node_id_or_serial {
            if node_id == id || object_serial == Some(u64::from(id)) {
                return true;
            }
        }
        false
    }
}

/// Idle wall-clock jump or cumulative PTS lag threshold (`150 ms`, matching AirPlay 2's
/// `had_idle_gap` window) beyond which [`AudioQuantumAccumulator`] re-anchors forward onto live
/// `CLOCK_MONOTONIC` while preserving strict PTS monotonicity.
pub const AUDIO_PTS_GAP_REANCHOR_NS: u64 = 150_000_000;

/// Normalizes an AirPlay 2 PipeWire capture sample rate to either native `48,000 Hz` or
/// `44,100 Hz` fallback.
#[inline]
pub const fn normalize_audio_sample_rate(sample_rate: u32) -> u32 {
    if sample_rate == AUDIO_SAMPLE_RATE_48K {
        AUDIO_SAMPLE_RATE_48K
    } else {
        AUDIO_SAMPLE_RATE
    }
}

/// Computes the exact integer-truncated nanosecond span of `samples` audio frames at
/// `sample_rate` (`48,000 Hz` or `44,100 Hz`) using `u128` rational arithmetic so long-running
/// streams accumulate zero rounding drift.
#[inline]
pub const fn exact_samples_duration_ns(samples: u64, sample_rate: u32) -> u64 {
    let sr = normalize_audio_sample_rate(sample_rate) as u128;
    (((samples as u128) * 1_000_000_000u128) / sr) as u64
}

/// Fixed-quantum PCM accumulator slicing arbitrary PipeWire chunk sizes (`256`, `512`, `1024`,
/// odd remainders) into exact `1408`-byte (`352` stereo S16LE samples @ `48 kHz` or `44.1 kHz`)
/// AirPlay 2 frames using an inline remainder buffer (zero `Vec::drain` byte shifting and
/// single-copy emission), anchored to a drift-free monotonic rational sample timeline.
pub struct AudioQuantumAccumulator {
    sample_rate: u32,
    frame_duration_ns: u64,
    pending: [u8; RAW_PCM_FRAME_BYTES],
    pending_len: usize,
    sequence: u64,
    anchor_pts_ns: Option<u64>,
    samples_since_anchor: u64,
    last_emitted_pts_ns: Option<u64>,
    last_push_wall_ns: Option<u64>,
}

impl AudioQuantumAccumulator {
    pub fn new() -> Self {
        Self::with_sample_rate(AUDIO_SAMPLE_RATE)
    }

    pub fn with_sample_rate(sample_rate: u32) -> Self {
        let sr = normalize_audio_sample_rate(sample_rate);
        Self {
            sample_rate: sr,
            frame_duration_ns: audio_frame_duration_ns(sr),
            pending: [0u8; RAW_PCM_FRAME_BYTES],
            pending_len: 0,
            sequence: 0,
            anchor_pts_ns: None,
            samples_since_anchor: 0,
            last_emitted_pts_ns: None,
            last_push_wall_ns: None,
        }
    }

    #[inline]
    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Nominal nanosecond duration of one `352`-sample ALAC/PCM frame at [`Self::sample_rate`].
    #[inline]
    pub const fn frame_duration_ns(&self) -> u64 {
        self.frame_duration_ns
    }

    /// Next monotonic frame sequence number (equal to total frames emitted so far).
    #[inline]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Presentation timestamp (`pts_ns`) of the most recently emitted frame, if any.
    #[inline]
    pub const fn last_emitted_pts_ns(&self) -> Option<u64> {
        self.last_emitted_pts_ns
    }

    /// Expected `pts_ns` of the next emitted frame on the current rational sample grid.
    #[inline]
    pub fn next_expected_pts_ns(&self) -> Option<u64> {
        self.anchor_pts_ns.map(|anchor| {
            anchor.saturating_add(exact_samples_duration_ns(
                self.samples_since_anchor,
                self.sample_rate,
            ))
        })
    }

    /// Discards any sub-quantum tail bytes buffered in `pending` without altering the monotonic
    /// frame sequence or timestamp timeline.
    pub fn reset_pending(&mut self) {
        self.pending_len = 0;
    }

    fn maybe_reanchor_for_gap(&mut self, base_pts_ns: u64) {
        let expected_next = self.next_expected_pts_ns();
        let wall_gap_exceeded = self.last_push_wall_ns.is_some_and(|prev_wall| {
            base_pts_ns.saturating_sub(prev_wall) > AUDIO_PTS_GAP_REANCHOR_NS
        });
        let lag_exceeded = expected_next.is_some_and(|expected| {
            base_pts_ns.saturating_sub(expected) > AUDIO_PTS_GAP_REANCHOR_NS
        });

        if wall_gap_exceeded || lag_exceeded {
            let expected = expected_next.unwrap_or(base_pts_ns);
            if base_pts_ns > expected {
                let min_mono = self.last_emitted_pts_ns.map_or(base_pts_ns, |prev| {
                    prev.saturating_add(self.frame_duration_ns)
                });
                self.anchor_pts_ns = Some(base_pts_ns.max(min_mono));
                self.samples_since_anchor = 0;
            }
        }
        self.last_push_wall_ns = Some(
            self.last_push_wall_ns
                .map_or(base_pts_ns, |prev| prev.max(base_pts_ns)),
        );
    }

    fn next_frame_pts(&mut self, fallback_base_pts_ns: u64) -> u64 {
        let anchor = match self.anchor_pts_ns {
            Some(a) => a,
            None => {
                let start = match self.last_emitted_pts_ns {
                    Some(prev) => {
                        fallback_base_pts_ns.max(prev.saturating_add(self.frame_duration_ns))
                    }
                    None => fallback_base_pts_ns,
                };
                self.anchor_pts_ns = Some(start);
                self.samples_since_anchor = 0;
                start
            }
        };

        let mut pts = anchor.saturating_add(exact_samples_duration_ns(
            self.samples_since_anchor,
            self.sample_rate,
        ));
        if let Some(prev) = self.last_emitted_pts_ns {
            if pts <= prev {
                pts = prev.saturating_add(self.frame_duration_ns.max(1));
            }
        }
        self.samples_since_anchor = self
            .samples_since_anchor
            .saturating_add(u64::from(ALAC_FRAME_SAMPLES));
        self.last_emitted_pts_ns = Some(pts);
        pts
    }

    fn build_frame(&mut self, fallback_base_pts_ns: u64, payload: Vec<u8>) -> AudioFrame {
        let seq = self.sequence;
        self.sequence = self.sequence.saturating_add(1);
        let pts_ns = self.next_frame_pts(fallback_base_pts_ns);
        AudioFrame {
            sequence: seq,
            sample_rate: self.sample_rate,
            channels: ALAC_CHANNELS,
            samples_per_channel: ALAC_FRAME_SAMPLES,
            pts_ns,
            format: AudioFormat::PcmS16Le,
            payload,
        }
    }

    /// Appends raw stereo `S16LE` PCM bytes and invokes `emit` for every complete
    /// `1408`-byte (`352`-sample) AirPlay 2 quantum.
    ///
    /// Emitted frame timestamps follow an exact rational sample timeline anchored to `base_pts_ns`
    /// (zero cumulative rounding drift and immune to callback burst jitter), re-anchoring cleanly
    /// forward after unpadded pauses exceeding [`AUDIO_PTS_GAP_REANCHOR_NS`].
    pub fn push_bytes<F>(&mut self, pcm_s16le: &[u8], base_pts_ns: u64, mut emit: F)
    where
        F: FnMut(AudioFrame),
    {
        if pcm_s16le.is_empty() {
            return;
        }

        self.maybe_reanchor_for_gap(base_pts_ns);

        if self.pending_len + pcm_s16le.len() < RAW_PCM_FRAME_BYTES {
            self.pending[self.pending_len..self.pending_len + pcm_s16le.len()]
                .copy_from_slice(pcm_s16le);
            self.pending_len += pcm_s16le.len();
            return;
        }

        let mut src_offset = 0usize;

        // 1. Complete any buffered partial quantum first
        if self.pending_len > 0 {
            let need = RAW_PCM_FRAME_BYTES - self.pending_len;
            let mut payload = Vec::with_capacity(RAW_PCM_FRAME_BYTES);
            payload.extend_from_slice(&self.pending[..self.pending_len]);
            payload.extend_from_slice(&pcm_s16le[..need]);
            self.pending_len = 0;
            src_offset = need;

            let frame = self.build_frame(base_pts_ns, payload);
            emit(frame);
        }

        // 2. Slice complete 1408-byte quanta directly from `pcm_s16le` (single copy, zero shift)
        while pcm_s16le.len() - src_offset >= RAW_PCM_FRAME_BYTES {
            let payload = pcm_s16le[src_offset..src_offset + RAW_PCM_FRAME_BYTES].to_vec();
            src_offset += RAW_PCM_FRAME_BYTES;

            let frame = self.build_frame(base_pts_ns, payload);
            emit(frame);
        }

        // 3. Stash any sub-quantum tail (< 1408 bytes) inline for the next callback
        let rem = pcm_s16le.len() - src_offset;
        if rem > 0 {
            self.pending[..rem].copy_from_slice(&pcm_s16le[src_offset..]);
            self.pending_len = rem;
        }
    }

    /// Zero-pads any partial sub-quantum tail currently buffered in `pending` and emits it as a
    /// complete `1408`-byte ALAC-ready frame so audio pausing mid-quantum never leaves stale bytes
    /// to click upon resume. Returns `true` if a partial frame was flushed.
    pub fn flush_pending_with_silence<F>(&mut self, now_pts_ns: u64, mut emit: F) -> bool
    where
        F: FnMut(AudioFrame),
    {
        if self.pending_len == 0 {
            return false;
        }
        self.maybe_reanchor_for_gap(now_pts_ns);
        self.pending[self.pending_len..RAW_PCM_FRAME_BYTES].fill(0);
        let payload = self.pending.to_vec();
        self.pending_len = 0;
        let frame = self.build_frame(now_pts_ns, payload);
        emit(frame);
        true
    }

    /// Emits a single `1408`-byte silence-padded frame on the exact monotonic sample timeline.
    ///
    /// If partial PCM bytes are currently buffered in `pending`, they are zero-padded and flushed
    /// first so the stream transitions cleanly into silence without dropping or deferring tail
    /// samples.
    pub fn emit_silence_frame<F>(&mut self, now_pts_ns: u64, mut emit: F)
    where
        F: FnMut(AudioFrame),
    {
        if self.flush_pending_with_silence(now_pts_ns, &mut emit) {
            return;
        }
        self.maybe_reanchor_for_gap(now_pts_ns);
        let frame = self.build_frame(now_pts_ns, vec![0u8; RAW_PCM_FRAME_BYTES]);
        emit(frame);
    }

    pub fn buffered_bytes(&self) -> usize {
        self.pending_len
    }
}

/// Configuration for drift-free silence keepalive emission when PipeWire desktop audio is idle,
/// paused, or unlinked (preventing AirPlay 2 `streamType = 96` starvation and `0x90` resets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SilencePacingConfig {
    /// Whether the capture worker emits paced `352`-sample zero-PCM frames during idle gaps.
    pub enabled: bool,
    /// Idle duration before silence pacing engages when zero PipeWire links are active
    /// (default: `40 ms`, well below AirPlay 2's `150 ms` discontinuity window).
    pub unlinked_idle_threshold: Duration,
    /// Idle duration before silence pacing engages when passive links (default sink monitor or
    /// isolated app stream) are active (default: `120 ms` — above standard `1024`/`2048`/`4096`
    /// PipeWire quanta, below AirPlay 2's `150 ms` idle-gap threshold).
    pub linked_idle_threshold: Duration,
    /// Emergency stall guard when `throwbeam_virtual_sink` (`node.pause-on-idle = false`) is
    /// active (default: `250 ms` so it never races the null sink's native PipeWire clock).
    pub virtual_sink_idle_threshold: Duration,
    /// Maximum number of silence frames emitted per pacer tick (default: `4`).
    pub max_burst_frames: usize,
}

impl SilencePacingConfig {
    /// Disables automatic silence keepalive injection (used by legacy constructors where the
    /// downstream consumer manages its own silence fallback).
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            unlinked_idle_threshold: Duration::from_millis(40),
            linked_idle_threshold: Duration::from_millis(120),
            virtual_sink_idle_threshold: Duration::from_millis(250),
            max_burst_frames: 4,
        }
    }

    /// Default standalone audio-only silence pacing tuned for AirPlay 2 speakers / HomePod /
    /// Apple TV (`streamType = 96`).
    pub const fn standalone_default() -> Self {
        Self {
            enabled: true,
            unlinked_idle_threshold: Duration::from_millis(40),
            linked_idle_threshold: Duration::from_millis(120),
            virtual_sink_idle_threshold: Duration::from_millis(250),
            max_burst_frames: 4,
        }
    }
}

impl Default for SilencePacingConfig {
    fn default() -> Self {
        Self::standalone_default()
    }
}

/// Pure, drift-free rational silence pacer coordinating smooth idle keepalive emission between
/// real PipeWire PCM bursts without ever racing active audio quanta.
#[derive(Debug, Clone)]
pub struct AudioSilencePacer {
    config: SilencePacingConfig,
    sample_rate: u32,
    started_at_ns: u64,
    last_pcm_ns: Option<u64>,
    silence_anchor_ns: Option<u64>,
    silence_frames_since_anchor: u64,
    total_silence_frames: u64,
}

impl AudioSilencePacer {
    pub fn new(sample_rate: u32, started_at_ns: u64, config: SilencePacingConfig) -> Self {
        Self {
            config,
            sample_rate: normalize_audio_sample_rate(sample_rate),
            started_at_ns,
            last_pcm_ns: None,
            silence_anchor_ns: None,
            silence_frames_since_anchor: 0,
            total_silence_frames: 0,
        }
    }

    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    #[inline]
    pub const fn is_in_silence_mode(&self) -> bool {
        self.silence_anchor_ns.is_some()
    }

    #[inline]
    pub const fn total_silence_frames(&self) -> u64 {
        self.total_silence_frames
    }

    /// Records arrival of live PipeWire PCM at `now_ns`, immediately disengaging silence pacing.
    pub fn on_pcm_received(&mut self, now_ns: u64) {
        self.last_pcm_ns = Some(self.last_pcm_ns.map_or(now_ns, |prev| prev.max(now_ns)));
        self.silence_anchor_ns = None;
        self.silence_frames_since_anchor = 0;
    }

    #[inline]
    fn idle_threshold_ns(&self, has_active_links: bool, uses_virtual_sink: bool) -> u64 {
        let dur = if uses_virtual_sink {
            self.config.virtual_sink_idle_threshold
        } else if has_active_links {
            self.config.linked_idle_threshold
        } else {
            self.config.unlinked_idle_threshold
        };
        dur.as_nanos().min(u64::MAX as u128) as u64
    }

    /// Returns how many `352`-sample silence frames are due at `now_ns`.
    ///
    /// Uses exact rational sample-rate math (`(elapsed_ns * sample_rate) / (352 * 1e9)`) so long
    /// idle periods pace at `48,000.000 Hz` / `44,100.000 Hz` with zero drift, while clamping
    /// extreme OS suspend/scheduler stalls to avoid flooding the ring buffer.
    pub fn frames_due(
        &mut self,
        now_ns: u64,
        has_active_links: bool,
        uses_virtual_sink: bool,
    ) -> usize {
        if !self.config.enabled {
            return 0;
        }
        let reference_ns = self.last_pcm_ns.unwrap_or(self.started_at_ns);
        let idle_ns = now_ns.saturating_sub(reference_ns);
        if idle_ns < self.idle_threshold_ns(has_active_links, uses_virtual_sink) {
            return 0;
        }

        let Some(anchor) = self.silence_anchor_ns else {
            self.silence_anchor_ns = Some(now_ns);
            self.silence_frames_since_anchor = 1;
            self.total_silence_frames = self.total_silence_frames.saturating_add(1);
            return 1;
        };

        let elapsed_ns = now_ns.saturating_sub(anchor) as u128;
        let denom = u128::from(ALAC_FRAME_SAMPLES) * 1_000_000_000u128;
        let expected_total = 1u64.saturating_add(
            ((elapsed_ns * u128::from(self.sample_rate)) / denom).min(u64::MAX as u128) as u64,
        );
        if expected_total <= self.silence_frames_since_anchor {
            return 0;
        }

        let due = expected_total - self.silence_frames_since_anchor;
        let max_burst = self.config.max_burst_frames.max(1) as u64;
        if due > max_burst.saturating_mul(4) {
            // Severe OS stall / suspend: re-anchor cleanly instead of flooding the 64-slot ring.
            self.silence_anchor_ns = Some(now_ns);
            self.silence_frames_since_anchor = 1;
            self.total_silence_frames = self.total_silence_frames.saturating_add(1);
            return 1;
        }

        let emit_count = due.min(max_burst);
        self.silence_frames_since_anchor =
            self.silence_frames_since_anchor.saturating_add(emit_count);
        self.total_silence_frames = self.total_silence_frames.saturating_add(emit_count);
        emit_count as usize
    }
}

/// How standalone PipeWire audio capture selects and routes desktop audio (no portal or video
/// stream required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioCaptureSource {
    /// Creates ThrowBeam's ephemeral `throwbeam_virtual_sink`, routes desktop default output to
    /// it (muting local speakers for zero echo), and captures its `monitor_FL`/`monitor_FR` ports.
    VirtualSink {
        /// Optional friendly sink description (e.g., `"ThrowBeam (HomePod)"`).
        description: Option<String>,
    },
    /// Attaches read-only to the host's active default PipeWire output sink monitor
    /// (`default.audio.sink`'s `monitor_FL`/`monitor_FR` ports) without muting local speakers or
    /// mutating PipeWire default-sink metadata. Automatically follows default output switches.
    DefaultSinkMonitor,
    /// Captures all active `Stream/Output/Audio` playback nodes pre-mute (works even when local
    /// hardware speakers are muted, without touching default-sink metadata).
    PreMuteSystemMix,
    /// Isolates a specific application or PipeWire playback node (`PipeWireNode` /
    /// `ApplicationProcess`).
    IsolatedTarget(AudioIsolationTarget),
}

impl AudioCaptureSource {
    /// Converts a legacy [`AudioIsolationTarget`] + optional virtual sink description into an
    /// explicit [`AudioCaptureSource`].
    pub fn from_isolation_target(
        target: AudioIsolationTarget,
        virtual_sink_description: Option<String>,
    ) -> Self {
        match target {
            AudioIsolationTarget::SystemMix {
                mute_local_speakers: true,
            } => Self::VirtualSink {
                description: virtual_sink_description,
            },
            AudioIsolationTarget::SystemMix {
                mute_local_speakers: false,
            } => Self::PreMuteSystemMix,
            other => Self::IsolatedTarget(other),
        }
    }
}

/// Configuration builder for standalone PipeWire audio-only capture (AirPlay 2 speakers, HomePod,
/// Apple TV audio-only sessions with no Wayland `ScreenCast` portal or video clock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandaloneAudioCaptureConfig {
    /// Audio routing source (`DefaultSinkMonitor`, `VirtualSink`, `PreMuteSystemMix`, or app).
    pub source: AudioCaptureSource,
    /// Capture sample rate (`48,000 Hz` native zero-resample or `44,100 Hz` ALAC fallback).
    pub sample_rate: u32,
    /// Drift-free idle silence keepalive pacing (enabled by default in standalone mode).
    pub silence_pacing: SilencePacingConfig,
    /// PipeWire `node.name` used when `source` is [`AudioCaptureSource::VirtualSink`].
    pub virtual_sink_name: String,
    /// Whether [`AudioCaptureSource::VirtualSink`] manages PipeWire `default.configured.audio.sink`
    /// and restores it on stop (ignored for non-virtual-sink sources).
    pub manage_default_sink: bool,
}

impl StandaloneAudioCaptureConfig {
    /// Captures the host's active default desktop output sink monitor (`monitor_FL`/`monitor_FR`)
    /// read-only at `48,000 Hz` with standalone silence pacing enabled.
    pub fn default_sink_monitor() -> Self {
        Self {
            source: AudioCaptureSource::DefaultSinkMonitor,
            sample_rate: AUDIO_SAMPLE_RATE_48K,
            silence_pacing: SilencePacingConfig::standalone_default(),
            virtual_sink_name: THROWBEAM_VIRTUAL_SINK_NAME.to_string(),
            manage_default_sink: false,
        }
    }

    /// Creates ThrowBeam's echo-free ephemeral virtual output sink (`throwbeam_virtual_sink`) at
    /// `48,000 Hz` with automatic default-sink routing + restore and standalone silence pacing.
    pub fn virtual_sink(description: Option<String>) -> Self {
        Self {
            source: AudioCaptureSource::VirtualSink { description },
            sample_rate: AUDIO_SAMPLE_RATE_48K,
            silence_pacing: SilencePacingConfig::standalone_default(),
            virtual_sink_name: THROWBEAM_VIRTUAL_SINK_NAME.to_string(),
            manage_default_sink: true,
        }
    }

    /// Captures all active `Stream/Output/Audio` playback streams pre-mute at `48,000 Hz` with
    /// standalone silence pacing enabled.
    pub fn pre_mute_system_mix() -> Self {
        Self {
            source: AudioCaptureSource::PreMuteSystemMix,
            sample_rate: AUDIO_SAMPLE_RATE_48K,
            silence_pacing: SilencePacingConfig::standalone_default(),
            virtual_sink_name: THROWBEAM_VIRTUAL_SINK_NAME.to_string(),
            manage_default_sink: false,
        }
    }

    /// Builds a standalone audio-only capture config from an [`AudioIsolationTarget`] and optional
    /// virtual sink description, with standalone silence pacing enabled.
    pub fn for_target(
        target: AudioIsolationTarget,
        virtual_sink_description: Option<String>,
    ) -> Self {
        let source = AudioCaptureSource::from_isolation_target(target, virtual_sink_description);
        let manage_default_sink = matches!(source, AudioCaptureSource::VirtualSink { .. });
        Self {
            source,
            sample_rate: AUDIO_SAMPLE_RATE_48K,
            silence_pacing: SilencePacingConfig::standalone_default(),
            virtual_sink_name: THROWBEAM_VIRTUAL_SINK_NAME.to_string(),
            manage_default_sink,
        }
    }

    /// Sets the capture sample rate, normalizing to `48,000 Hz` or `44,100 Hz`.
    pub const fn with_sample_rate(mut self, sample_rate: u32) -> Self {
        self.sample_rate = normalize_audio_sample_rate(sample_rate);
        self
    }

    /// Configures `44,100 Hz` stereo capture (for HomePod / legacy AirPlay 2 `44.1 kHz` ALAC).
    pub const fn with_alac_44k1(self) -> Self {
        self.with_sample_rate(AUDIO_SAMPLE_RATE)
    }

    /// Configures native zero-resample `48,000 Hz` stereo capture.
    pub const fn with_alac_48k(self) -> Self {
        self.with_sample_rate(AUDIO_SAMPLE_RATE_48K)
    }

    /// Overrides the idle silence pacing configuration.
    pub const fn with_silence_pacing(mut self, silence_pacing: SilencePacingConfig) -> Self {
        self.silence_pacing = silence_pacing;
        self
    }

    /// Disables automatic idle silence keepalive frames.
    pub const fn without_silence_pacing(mut self) -> Self {
        self.silence_pacing = SilencePacingConfig::disabled();
        self
    }

    /// Sets a friendly sink description when using [`AudioCaptureSource::VirtualSink`].
    pub fn with_virtual_sink_description(mut self, description: impl Into<String>) -> Self {
        if let AudioCaptureSource::VirtualSink {
            description: ref mut desc,
        } = self.source
        {
            *desc = Some(description.into());
        }
        self
    }

    /// Overrides the virtual sink PipeWire `node.name` (primarily for isolated tests).
    pub fn with_virtual_sink_name(mut self, name: impl Into<String>) -> Self {
        self.virtual_sink_name = name.into();
        self
    }

    /// Controls whether [`AudioCaptureSource::VirtualSink`] updates PipeWire default-sink metadata.
    pub const fn with_manage_default_sink(mut self, manage: bool) -> Self {
        self.manage_default_sink = manage;
        self
    }

    /// Returns `true` when this config creates and monitors ThrowBeam's virtual output sink.
    #[inline]
    pub fn uses_virtual_sink(&self) -> bool {
        matches!(self.source, AudioCaptureSource::VirtualSink { .. })
    }
}

impl Default for StandaloneAudioCaptureConfig {
    fn default() -> Self {
        Self::default_sink_monitor()
    }
}

/// Extracts the PipeWire sink `node.name` from a PipeWire `"default"` metadata value such as
/// `{"name":"alsa_output.pci-0000_00_1f.3.analog-stereo"}` (or a plain non-JSON sink name).
pub fn parse_pipewire_default_sink_name(meta_value: Option<&str>) -> Option<String> {
    let raw = meta_value?.trim();
    if raw.is_empty() {
        return None;
    }
    if !raw.starts_with('{') {
        return Some(raw.to_string());
    }

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let (key, next_idx) = parse_json_string(raw, i)?;
            i = next_idx;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b':' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if key == "name" {
                    if i < bytes.len() && bytes[i] == b'"' {
                        let (val, _) = parse_json_string(raw, i)?;
                        let trimmed = val.trim();
                        return (!trimmed.is_empty()).then(|| trimmed.to_string());
                    }
                    return None;
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

fn parse_json_string(input: &str, open_quote_idx: usize) -> Option<(String, usize)> {
    let bytes = input.as_bytes();
    if bytes.get(open_quote_idx) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut idx = open_quote_idx + 1;
    let rest = input.get(idx..)?;
    let mut chars = rest.char_indices();
    while let Some((rel, ch)) = chars.next() {
        match ch {
            '"' => {
                idx = open_quote_idx + 1 + rel + 1;
                return Some((out, idx));
            }
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

/// Native `48,000 Hz` PipeWire capture stream latency (`1024/48000` = `21.33 ms`), matching
/// PipeWire, Chromium/Brave, and EasyEffects 1:1 with **zero resampling**.
pub const THROWBEAM_CAPTURE_NODE_LATENCY_48K: &str = "1024/48000";

/// Fallback `44,100 Hz` PipeWire capture stream latency (`1024/44100` = `23.22 ms`, mapping to
/// `1114 >= 1024` samples at `48 kHz` so upstream DSP graphs never down-shift to `256/48000`).
pub const THROWBEAM_CAPTURE_NODE_LATENCY_44K1: &str = "1024/44100";

/// Default PipeWire capture stream latency target (`1024/48000`).
pub const THROWBEAM_CAPTURE_NODE_LATENCY: &str = THROWBEAM_CAPTURE_NODE_LATENCY_48K;

/// Returns the PipeWire `NODE_LATENCY` fraction (`"1024/48000"` or `"1024/44100"`) for `sample_rate`.
#[inline]
pub const fn capture_node_latency_for_rate(sample_rate: u32) -> &'static str {
    if sample_rate == AUDIO_SAMPLE_RATE_48K {
        THROWBEAM_CAPTURE_NODE_LATENCY_48K
    } else {
        THROWBEAM_CAPTURE_NODE_LATENCY_44K1
    }
}

/// Mastering-grade `libspa-audioconvert` Kaiser-windowed sinc resampler quality (`10`) used
/// only when falling back to `44.1 kHz` (`> 100 dB` stopband attenuation; bypassed at `48 kHz`).
pub const THROWBEAM_RESAMPLE_QUALITY: &str = "10";

/// Converts a single IEEE-754 `f32` audio sample into `i16` PCM with **100% linear unity gain**
/// across the entire `[-1.0, +1.0]` (`<= 0 dBFS`) dynamic range (`0.00%` harmonic distortion),
/// while cleanly clamping `> 0 dBFS` upstream DSP overshoots (e.g., EasyEffects exciter peaks)
/// to `[-32768, 32767]` without integer wraparound (`NaN -> 0`).
#[inline]
pub fn linear_f32_to_s16(sample: f32) -> i16 {
    if sample.is_nan() {
        return 0;
    }
    if !sample.is_finite() {
        return if sample.is_sign_negative() {
            i16::MIN
        } else {
            i16::MAX
        };
    }
    (sample * 32_767.0).round().clamp(-32_768.0, 32_767.0) as i16
}

/// Alias for [`linear_f32_to_s16`]: 100% linear unity `f32 -> i16` conversion up to `0 dBFS`
/// with saturation clamping for `|sample| > 1.0`.
#[inline]
pub fn soft_clip_f32_to_s16(sample: f32) -> i16 {
    linear_f32_to_s16(sample)
}

/// Converts interleaved `F32LE` PCM bytes into `S16LE` PCM bytes inside `dst` (zero heap allocations
/// once `dst` reaches steady-state capacity) and returns the instantaneous peak level in permille
/// (`0..=1000`).
pub fn convert_f32le_to_s16le_into(f32le_bytes: &[u8], dst: &mut Vec<u8>) -> u32 {
    let samples = f32le_bytes.as_chunks::<4>().0;
    dst.clear();
    let needed = samples.len().saturating_mul(2);
    if dst.capacity() < needed {
        dst.reserve(needed - dst.capacity());
    }
    let mut max_abs: u16 = 0;
    for chunk in samples {
        let f = f32::from_le_bytes(*chunk);
        let s16 = linear_f32_to_s16(f);
        let abs = s16.unsigned_abs();
        if abs > max_abs {
            max_abs = abs;
        }
        dst.extend_from_slice(&s16.to_le_bytes());
    }
    ((u32::from(max_abs) * 1000) / 32_767).min(1000)
}

/// Auto-vectorization friendly 16-lane `S16LE` peak level estimator returning permille (`0..=1000`).
#[cfg(test)]
#[inline]
fn compute_pcm_s16le_peak_permille(pcm_slice: &[u8]) -> u32 {
    let (blocks, rem_bytes) = pcm_slice.as_chunks::<32>();
    let mut lanes = [0u16; 16];
    for block in blocks {
        let (pairs, _) = block.as_chunks::<2>();
        for (lane, &[lo, hi]) in lanes.iter_mut().zip(pairs.iter()) {
            let abs = i16::from_le_bytes([lo, hi]).unsigned_abs();
            if abs > *lane {
                *lane = abs;
            }
        }
    }
    let mut max_abs = lanes.into_iter().max().unwrap_or(0);
    for &[lo, hi] in rem_bytes.as_chunks::<2>().0 {
        let abs = i16::from_le_bytes([lo, hi]).unsigned_abs();
        if abs > max_abs {
            max_abs = abs;
        }
    }
    ((u32::from(max_abs) * 1000) / 32_768).min(1000)
}

impl Default for AudioQuantumAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

fn build_audio_pod_with_format(
    sample_rate: u32,
    format: SpaAudioFormat,
) -> Result<Vec<u8>, CoreError> {
    let sr = normalize_audio_sample_rate(sample_rate);
    let mut info = AudioInfoRaw::new();
    info.set_format(format);
    info.set_rate(sr);
    info.set_channels(u32::from(ALAC_CHANNELS));
    let mut pos = [0u32; spa_sys::SPA_AUDIO_MAX_CHANNELS as usize];
    pos[0] = spa_sys::SPA_AUDIO_CHANNEL_FL;
    pos[1] = spa_sys::SPA_AUDIO_CHANNEL_FR;
    info.set_position(pos);

    let props: Vec<Property> = info.into();
    let obj = Value::Object(Object {
        type_: SpaTypes::ObjectParamFormat.as_raw(),
        id: ParamType::EnumFormat.as_raw(),
        properties: props,
    });

    PodSerializer::serialize(Cursor::new(Vec::new()), &obj)
        .map(|(cursor, _)| cursor.into_inner())
        .map_err(|e| {
            CoreError::Capture(format!(
                "failed to serialize PipeWire audio format pod: {e:?}"
            ))
        })
}

/// Builds the `SPA_PARAM_EnumFormat` pod requesting exact `sample_rate Hz / F32LE / 2ch` (`FL`, `FR`).
/// At `48,000 Hz`, this matches PipeWire, Chromium/Brave, and EasyEffects 1:1 with **zero resampling**.
fn build_audio_f32le_pod(sample_rate: u32) -> Result<Vec<u8>, CoreError> {
    build_audio_pod_with_format(sample_rate, SpaAudioFormat::F32LE)
}

#[cfg(test)]
fn build_audio_44k1_f32le_pod() -> Result<Vec<u8>, CoreError> {
    build_audio_f32le_pod(AUDIO_SAMPLE_RATE)
}

/// Builds an `S16LE` `44100 Hz / 2ch` (`FL`, `FR`) format pod (used by simulated test streams).
#[cfg(test)]
fn build_audio_44k1_s16le_pod() -> Result<Vec<u8>, CoreError> {
    build_audio_pod_with_format(AUDIO_SAMPLE_RATE, SpaAudioFormat::S16LE)
}

/// Active PipeWire audio capture thread feeding lock-free `ZeroCopyRingBuffer<AudioFrame, 64>`.
pub struct PipeWireAudioCapture {
    quit_tx: pw::channel::Sender<()>,
    reassert_tx: pw::channel::Sender<()>,
    running: Arc<AtomicBool>,
    sample_rate: u32,
    uses_virtual_sink: bool,
    uses_silence_pacing: bool,
    clock_base: Arc<MonotonicClockBase>,
    audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
    audio_notify: Arc<tokio::sync::Notify>,
    virtual_sink_node_id: Arc<AtomicU32>,
    monitored_sink_node_id: Arc<AtomicU32>,
    active_links: Arc<AtomicUsize>,
    peak_permille: Arc<AtomicU32>,
    silence_frames_emitted: Arc<AtomicU64>,
    join_handle: Option<JoinHandle<()>>,
}

impl PipeWireAudioCapture {
    /// Starts a zero-DSP `48000 Hz / F32LE -> S16LE / 2ch` PipeWire audio capture stream.
    ///
    /// Both `SystemMix` (matching ALL active `Stream/Output/Audio` playback nodes **pre-mute**,
    /// so muting local laptop speakers never silences ThrowBeam!) and per-app isolation
    /// (`ApplicationProcess` / `PipeWireNode`) connect `Stream/Input/Audio` **WITHOUT
    /// `StreamFlags::AUTOCONNECT`** and **WITHOUT `stream.capture.sink = "true"`** (zero risk of
    /// WirePlumber routing a microphone or a muted/suspended speaker sink), and run a live
    /// `pw::registry::Registry` listener dynamically linking all current & newly spawned matching
    /// `Stream/Output/Audio` ports (`FL`/`FR`/mono) via `link-factory`.
    pub fn start(
        target: AudioIsolationTarget,
        clock_base: Arc<MonotonicClockBase>,
        audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
        audio_notify: Arc<tokio::sync::Notify>,
    ) -> Result<Self, CoreError> {
        Self::start_with_metrics(target, clock_base, audio_ring, audio_notify, None, None)
    }

    /// Starts PipeWire audio capture and mirrors live link count & PCM peak level (`0..=1000`)
    /// into the supplied lock-free telemetry atomics.
    pub fn start_with_metrics(
        target: AudioIsolationTarget,
        clock_base: Arc<MonotonicClockBase>,
        audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
        audio_notify: Arc<tokio::sync::Notify>,
        telemetry_links: Option<Arc<AtomicU32>>,
        telemetry_peak: Option<Arc<AtomicU32>>,
    ) -> Result<Self, CoreError> {
        Self::start_with_options(
            target,
            None,
            clock_base,
            audio_ring,
            audio_notify,
            telemetry_links,
            telemetry_peak,
        )
    }

    /// Starts PipeWire audio capture at `48,000 Hz` with an optional friendly description for the
    /// virtual PipeWire ThrowBeam output sink (`SystemMix { mute_local_speakers: true }`) and optional
    /// lock-free telemetry atomics.
    pub fn start_with_options(
        target: AudioIsolationTarget,
        virtual_sink_description: Option<String>,
        clock_base: Arc<MonotonicClockBase>,
        audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
        audio_notify: Arc<tokio::sync::Notify>,
        telemetry_links: Option<Arc<AtomicU32>>,
        telemetry_peak: Option<Arc<AtomicU32>>,
    ) -> Result<Self, CoreError> {
        Self::start_with_rate(
            target,
            virtual_sink_description,
            AUDIO_SAMPLE_RATE_48K,
            clock_base,
            audio_ring,
            audio_notify,
            telemetry_links,
            telemetry_peak,
        )
    }

    /// Starts PipeWire audio capture at an explicit sample rate (`48,000 Hz` native zero-resample
    /// or `44,100 Hz` fallback).
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_rate(
        target: AudioIsolationTarget,
        virtual_sink_description: Option<String>,
        sample_rate: u32,
        clock_base: Arc<MonotonicClockBase>,
        audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
        audio_notify: Arc<tokio::sync::Notify>,
        telemetry_links: Option<Arc<AtomicU32>>,
        telemetry_peak: Option<Arc<AtomicU32>>,
    ) -> Result<Self, CoreError> {
        Self::start_internal(
            target,
            virtual_sink_description,
            THROWBEAM_VIRTUAL_SINK_NAME.to_string(),
            true,
            sample_rate,
            clock_base,
            audio_ring,
            audio_notify,
            telemetry_links,
            telemetry_peak,
        )
    }

    /// Starts standalone audio-only PipeWire capture using an explicit
    /// [`StandaloneAudioCaptureConfig`] and caller-provided `clock_base`, `audio_ring`,
    /// `audio_notify`, and optional telemetry atomics (zero portal or video dependency).
    #[allow(clippy::too_many_arguments)]
    pub fn start_standalone(
        config: StandaloneAudioCaptureConfig,
        clock_base: Arc<MonotonicClockBase>,
        audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
        audio_notify: Arc<tokio::sync::Notify>,
        telemetry_links: Option<Arc<AtomicU32>>,
        telemetry_peak: Option<Arc<AtomicU32>>,
    ) -> Result<Self, CoreError> {
        Self::start_with_config(
            config,
            clock_base,
            audio_ring,
            audio_notify,
            telemetry_links,
            telemetry_peak,
        )
    }

    /// Starts completely self-contained standalone audio-only PipeWire capture with its own
    /// [`MonotonicClockBase`], `ZeroCopyRingBuffer<AudioFrame, 64>`, and `tokio::sync::Notify`
    /// accessible via [`Self::clock_base`], [`Self::audio_ring`], and [`Self::audio_notify`].
    pub fn start_audio_only(config: StandaloneAudioCaptureConfig) -> Result<Self, CoreError> {
        let clock_base = Arc::new(MonotonicClockBase::now());
        let audio_ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let audio_notify = Arc::new(tokio::sync::Notify::new());
        Self::start_with_config(config, clock_base, audio_ring, audio_notify, None, None)
    }

    /// Starts read-only capture of the host's default desktop PipeWire output sink monitor
    /// (`monitor_FL`/`monitor_FR`) at `sample_rate` (`48,000 Hz` or `44,100 Hz`) with standalone
    /// drift-free silence pacing enabled and zero mutation of system default-sink metadata.
    pub fn start_default_monitor(
        sample_rate: u32,
        clock_base: Arc<MonotonicClockBase>,
        audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
        audio_notify: Arc<tokio::sync::Notify>,
    ) -> Result<Self, CoreError> {
        let config =
            StandaloneAudioCaptureConfig::default_sink_monitor().with_sample_rate(sample_rate);
        Self::start_with_config(config, clock_base, audio_ring, audio_notify, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_internal(
        target: AudioIsolationTarget,
        virtual_sink_description: Option<String>,
        virtual_sink_name: String,
        manage_default_sink: bool,
        sample_rate: u32,
        clock_base: Arc<MonotonicClockBase>,
        audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
        audio_notify: Arc<tokio::sync::Notify>,
        telemetry_links: Option<Arc<AtomicU32>>,
        telemetry_peak: Option<Arc<AtomicU32>>,
    ) -> Result<Self, CoreError> {
        let config = StandaloneAudioCaptureConfig::for_target(target, virtual_sink_description)
            .with_sample_rate(sample_rate)
            .with_virtual_sink_name(virtual_sink_name)
            .with_manage_default_sink(manage_default_sink)
            .without_silence_pacing();
        Self::start_with_config(
            config,
            clock_base,
            audio_ring,
            audio_notify,
            telemetry_links,
            telemetry_peak,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_config(
        mut config: StandaloneAudioCaptureConfig,
        clock_base: Arc<MonotonicClockBase>,
        audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
        audio_notify: Arc<tokio::sync::Notify>,
        telemetry_links: Option<Arc<AtomicU32>>,
        telemetry_peak: Option<Arc<AtomicU32>>,
    ) -> Result<Self, CoreError> {
        let normalized_sr = normalize_audio_sample_rate(config.sample_rate);
        config.sample_rate = normalized_sr;
        let uses_virtual_sink = config.uses_virtual_sink();
        let uses_silence_pacing = config.silence_pacing.enabled;

        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let (reassert_tx, reassert_rx) = pw::channel::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), CoreError>>(1);
        let running = Arc::new(AtomicBool::new(true));
        let running_thread = Arc::clone(&running);
        let active_links = Arc::new(AtomicUsize::new(0));
        let active_links_thread = Arc::clone(&active_links);
        let virtual_sink_node_id = Arc::new(AtomicU32::new(pw::constants::ID_ANY));
        let virtual_sink_node_id_thread = Arc::clone(&virtual_sink_node_id);
        let monitored_sink_node_id = Arc::new(AtomicU32::new(pw::constants::ID_ANY));
        let monitored_sink_node_id_thread = Arc::clone(&monitored_sink_node_id);
        let peak_permille = telemetry_peak.unwrap_or_else(|| Arc::new(AtomicU32::new(0)));
        let peak_thread = Arc::clone(&peak_permille);
        let silence_frames_emitted = Arc::new(AtomicU64::new(0));
        let silence_frames_thread = Arc::clone(&silence_frames_emitted);

        let clock_thread = Arc::clone(&clock_base);
        let ring_thread = Arc::clone(&audio_ring);
        let notify_thread = Arc::clone(&audio_notify);

        let join_handle = thread::Builder::new()
            .name("throwbeam-pw-audio".to_string())
            .spawn(move || {
                pw::init();
                let mut ready_tx_opt = Some(ready_tx);
                let res = run_pw_audio_loop(
                    config,
                    clock_thread,
                    ring_thread,
                    notify_thread,
                    quit_rx,
                    reassert_rx,
                    running_thread,
                    virtual_sink_node_id_thread,
                    monitored_sink_node_id_thread,
                    active_links_thread,
                    telemetry_links,
                    peak_thread,
                    silence_frames_thread,
                    &mut ready_tx_opt,
                );
                if let Err(e) = res {
                    if let Some(tx) = ready_tx_opt.take() {
                        let _ = tx.send(Err(e.clone()));
                    }
                    eprintln!("[ThrowBeam][pw-audio] loop exited with error: {e}");
                }
            })
            .map_err(|e| CoreError::Capture(format!("failed to spawn pw-audio thread: {e}")))?;

        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => Ok(Self {
                quit_tx,
                reassert_tx,
                running,
                sample_rate: normalized_sr,
                uses_virtual_sink,
                uses_silence_pacing,
                clock_base,
                audio_ring,
                audio_notify,
                virtual_sink_node_id,
                monitored_sink_node_id,
                active_links,
                peak_permille,
                silence_frames_emitted,
                join_handle: Some(join_handle),
            }),
            Ok(Err(e)) => {
                running.store(false, Ordering::Release);
                let _ = join_handle.join();
                Err(e)
            }
            Err(_) => {
                running.store(false, Ordering::Release);
                let _ = quit_tx.send(());
                let _ = join_handle.join();
                Err(CoreError::Capture(
                    "timed out waiting for PipeWire audio stream initialization".to_string(),
                ))
            }
        }
    }

    /// Returns the active PipeWire capture sample rate (`48,000 Hz` or `44,100 Hz`).
    #[inline]
    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Returns `true` while the PipeWire audio capture thread is active.
    #[inline]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Returns the shared [`MonotonicClockBase`] anchoring this capture stream's `pts_ns` timeline.
    #[inline]
    pub fn clock_base(&self) -> &Arc<MonotonicClockBase> {
        &self.clock_base
    }

    /// Returns the lock-free `ZeroCopyRingBuffer<AudioFrame, 64>` fed by this capture stream.
    #[inline]
    pub fn audio_ring(&self) -> &Arc<ZeroCopyRingBuffer<AudioFrame, 64>> {
        &self.audio_ring
    }

    /// Returns the wakeup notifier signaled whenever one or more audio frames are enqueued.
    #[inline]
    pub fn audio_notify(&self) -> &Arc<tokio::sync::Notify> {
        &self.audio_notify
    }

    /// Returns `true` when backed by ThrowBeam's continuous `support.null-audio-sink` virtual
    /// output sink (`SystemMix { mute_local_speakers: true }`), whose monitor ports emit
    /// PipeWire-clocked zero PCM automatically even when zero applications are playing.
    pub fn uses_virtual_sink(&self) -> bool {
        self.uses_virtual_sink
    }

    /// Returns `true` when built-in drift-free idle silence pacing is enabled on this capture worker.
    #[inline]
    pub const fn uses_silence_pacing(&self) -> bool {
        self.uses_silence_pacing
    }

    /// Returns the PipeWire global `node.id` of the active virtual ThrowBeam output sink
    /// (`throwbeam_virtual_sink`), or `None` when not in virtual-sink mode or not yet bound.
    pub fn virtual_sink_node_id(&self) -> Option<u32> {
        let raw = self.virtual_sink_node_id.load(Ordering::Acquire);
        (raw != pw::constants::ID_ANY).then_some(raw)
    }

    /// Returns the PipeWire global `node.id` of the active monitored default desktop output sink
    /// in [`AudioCaptureSource::DefaultSinkMonitor`] mode, or `None` when not monitoring a
    /// default sink or not yet resolved.
    pub fn monitored_sink_node_id(&self) -> Option<u32> {
        let raw = self.monitored_sink_node_id.load(Ordering::Acquire);
        (raw != pw::constants::ID_ANY).then_some(raw)
    }

    /// Returns the number of live dynamic `pipewire::link::Link` connections currently active.
    pub fn active_link_count(&self) -> usize {
        self.active_links.load(Ordering::Relaxed)
    }

    /// Returns the most recent captured audio peak level in permille (`0..=1000`).
    pub fn peak_level_permille(&self) -> u32 {
        self.peak_permille.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of silence-padded keepalive frames emitted by the built-in
    /// silence pacer since this capture worker started.
    pub fn silence_frames_emitted(&self) -> u64 {
        self.silence_frames_emitted.load(Ordering::Relaxed)
    }

    /// Re-arms virtual-sink default routing protection across Wayland display/portal hot-swaps
    /// (e.g., when GNOME Mutter adds or removes `Meta-0` for `Extend Display`), ensuring system
    /// audio stays routed to `throwbeam_virtual_sink`.
    pub fn reassert_virtual_sink(&self) {
        if self.running.load(Ordering::Acquire) {
            let _ = self.reassert_tx.send(());
        }
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Release);
        self.virtual_sink_node_id
            .store(pw::constants::ID_ANY, Ordering::Release);
        self.monitored_sink_node_id
            .store(pw::constants::ID_ANY, Ordering::Release);
        let _ = self.quit_tx.send(());
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PipeWireAudioCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AudioChannelKind {
    Fl,
    Fr,
    Mono,
    Other,
}

fn classify_port_channel(channel_prop: Option<&str>, port_name: Option<&str>) -> AudioChannelKind {
    if let Some(ch) = channel_prop {
        match ch.to_ascii_uppercase().as_str() {
            "FL" | "L" => return AudioChannelKind::Fl,
            "FR" | "R" => return AudioChannelKind::Fr,
            "MONO" | "FC" => return AudioChannelKind::Mono,
            _ => {}
        }
    }
    if let Some(name) = port_name {
        let upper = name.to_ascii_uppercase();
        if upper.ends_with("_FL") || upper.ends_with("_0") {
            return AudioChannelKind::Fl;
        }
        if upper.ends_with("_FR") || upper.ends_with("_1") {
            return AudioChannelKind::Fr;
        }
        if upper.contains("MONO") {
            return AudioChannelKind::Mono;
        }
    }
    AudioChannelKind::Other
}

fn parse_aux_channel_index(channel_prop: Option<&str>, port_name: Option<&str>) -> Option<u32> {
    if let Some(ch) = channel_prop {
        let upper = ch.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("AUX") {
            if let Ok(idx) = rest.parse::<u32>() {
                return Some(idx);
            }
        }
    }
    if let Some(name) = port_name {
        let upper = name.to_ascii_uppercase();
        if let Some((_, tail)) = upper.rsplit_once("_AUX") {
            if let Ok(idx) = tail.parse::<u32>() {
                return Some(idx);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct CandidateNode {
    node_id: u32,
    object_serial: Option<u64>,
    client_id: Option<u32>,
    pid: Option<u32>,
    app_name: Option<String>,
    binary: Option<String>,
    node_name: Option<String>,
    sec_label: Option<String>,
}

#[derive(Debug, Clone)]
struct TrackedPort {
    port_id: u32,
    node_id: u32,
    is_output: bool,
    is_monitor: bool,
    channel: AudioChannelKind,
    aux_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiscoveredSinkNode {
    node_id: u32,
    node_name: String,
    priority_session: i32,
    is_duplex: bool,
}

/// Pure, read-only tracker resolving the host's active default PipeWire output sink
/// (`default.audio.sink` -> `default.configured.audio.sink` -> highest-priority `Audio/Sink`)
/// without mutating PipeWire metadata.
#[derive(Debug, Default)]
struct DefaultSinkMonitorTracker {
    default_active_sink: Option<String>,
    default_configured_sink: Option<String>,
    metadata_synced: bool,
    sinks: BTreeMap<u32, DiscoveredSinkNode>,
}

impl DefaultSinkMonitorTracker {
    fn on_sink_added(
        &mut self,
        node_id: u32,
        node_name: String,
        priority_session: i32,
        is_duplex: bool,
    ) {
        self.sinks.insert(
            node_id,
            DiscoveredSinkNode {
                node_id,
                node_name,
                priority_session,
                is_duplex,
            },
        );
    }

    fn on_node_removed(&mut self, node_id: u32) -> bool {
        self.sinks.remove(&node_id).is_some()
    }

    fn on_default_active_property(&mut self, value: Option<&str>) {
        self.default_active_sink = parse_pipewire_default_sink_name(value);
    }

    fn on_default_configured_property(&mut self, value: Option<&str>) {
        self.default_configured_sink = parse_pipewire_default_sink_name(value);
    }

    fn mark_metadata_synced(&mut self) {
        self.metadata_synced = true;
    }

    fn resolved_sink_node_id(&self) -> Option<u32> {
        if let Some(ref active_name) = self.default_active_sink {
            if let Some(s) = self.sinks.values().find(|s| s.node_name == *active_name) {
                return Some(s.node_id);
            }
        }
        if let Some(ref cfg_name) = self.default_configured_sink {
            if let Some(s) = self.sinks.values().find(|s| s.node_name == *cfg_name) {
                return Some(s.node_id);
            }
        }
        if !self.metadata_synced {
            return None;
        }
        // Fallback when WirePlumber hasn't populated `default.audio.sink`: prefer the highest
        // `priority.session` non-ThrowBeam `Audio/Sink` (tie-break by lowest `node_id`).
        self.sinks
            .values()
            .filter(|s| !DefaultSinkPolicy::is_ours(Some(s.node_name.as_str())))
            .max_by(|a, b| {
                a.priority_session
                    .cmp(&b.priority_session)
                    .then_with(|| b.node_id.cmp(&a.node_id))
            })
            .map(|s| s.node_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkerMode {
    VirtualSink,
    DefaultSinkMonitor,
    AppStreams,
}

struct DynamicLinkerState {
    mode: LinkerMode,
    matcher: AppAudioMatcher,
    my_node_name: String,
    /// When in `LinkerMode::VirtualSink`, we ONLY link to this virtual `Audio/Sink`'s
    /// `monitor_FL`/`monitor_FR` output ports so WirePlumber applies GNOME volume/mute and routes
    /// all apps away from laptop speakers.
    virtual_sink_name: Option<String>,
    virtual_sink_node_id: Option<u32>,
    published_virtual_sink_node_id: Arc<AtomicU32>,
    default_sink_tracker: DefaultSinkMonitorTracker,
    monitored_sink_node_id: Option<u32>,
    published_monitored_sink_node_id: Arc<AtomicU32>,
    our_node_id: Option<u32>,
    clients: HashMap<u32, ClientMeta>,
    candidate_nodes: HashMap<u32, CandidateNode>,
    matched_nodes: HashMap<u32, ()>,
    ports: HashMap<u32, TrackedPort>,
    /// Active `pipewire::link::Link` proxies keyed by `(out_port_id, in_port_id)`.
    /// Dropping an entry automatically removes the link (`object.linger = "false"`).
    active_links: HashMap<(u32, u32), (u32, Link)>,
    active_link_counter: Arc<AtomicUsize>,
    telemetry_links: Option<Arc<AtomicU32>>,
    peak_permille: Option<Arc<AtomicU32>>,
}

impl DynamicLinkerState {
    #[cfg(test)]
    fn new(
        matcher: AppAudioMatcher,
        my_node_name: String,
        virtual_sink_name: Option<String>,
        published_virtual_sink_node_id: Arc<AtomicU32>,
        active_link_counter: Arc<AtomicUsize>,
        telemetry_links: Option<Arc<AtomicU32>>,
    ) -> Self {
        let mode = if virtual_sink_name.is_some() {
            LinkerMode::VirtualSink
        } else {
            LinkerMode::AppStreams
        };
        Self::new_with_mode(
            mode,
            matcher,
            my_node_name,
            virtual_sink_name,
            published_virtual_sink_node_id,
            Arc::new(AtomicU32::new(pw::constants::ID_ANY)),
            active_link_counter,
            telemetry_links,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_mode(
        mode: LinkerMode,
        matcher: AppAudioMatcher,
        my_node_name: String,
        virtual_sink_name: Option<String>,
        published_virtual_sink_node_id: Arc<AtomicU32>,
        published_monitored_sink_node_id: Arc<AtomicU32>,
        active_link_counter: Arc<AtomicUsize>,
        telemetry_links: Option<Arc<AtomicU32>>,
        peak_permille: Option<Arc<AtomicU32>>,
    ) -> Self {
        Self {
            mode,
            matcher,
            my_node_name,
            virtual_sink_name,
            virtual_sink_node_id: None,
            published_virtual_sink_node_id,
            default_sink_tracker: DefaultSinkMonitorTracker::default(),
            monitored_sink_node_id: None,
            published_monitored_sink_node_id,
            our_node_id: None,
            clients: HashMap::new(),
            candidate_nodes: HashMap::new(),
            matched_nodes: HashMap::new(),
            ports: HashMap::new(),
            active_links: HashMap::new(),
            active_link_counter,
            telemetry_links,
            peak_permille,
        }
    }

    fn publish_link_count(&self) {
        let count = self.active_links.len();
        self.active_link_counter.store(count, Ordering::Relaxed);
        if let Some(ref tl) = self.telemetry_links {
            tl.store(count as u32, Ordering::Relaxed);
        }
        if count == 0 {
            if let Some(ref peak) = self.peak_permille {
                peak.store(0, Ordering::Relaxed);
            }
        }
    }

    fn node_matches(&self, n: &CandidateNode) -> bool {
        if self.mode != LinkerMode::AppStreams {
            return false;
        }
        if Some(n.node_id) == self.our_node_id {
            return false;
        }
        if n.node_name.as_deref() == Some(self.my_node_name.as_str()) {
            return false;
        }
        let cm = n.client_id.and_then(|cid| self.clients.get(&cid));
        let pid = n.pid.or_else(|| cm.and_then(|c| c.pid));
        let binary = n
            .binary
            .as_deref()
            .or_else(|| cm.and_then(|c| c.binary.as_deref()));
        let sec_label = n
            .sec_label
            .as_deref()
            .or_else(|| cm.and_then(|c| c.sec_label.as_deref()));
        self.matcher.matches_fields(
            n.node_id,
            n.object_serial,
            pid,
            n.app_name.as_deref(),
            binary,
            n.node_name.as_deref(),
            sec_label,
        )
    }

    fn sync_monitored_sink_selection(&mut self) -> bool {
        if self.mode != LinkerMode::DefaultSinkMonitor {
            return false;
        }
        let next = self.default_sink_tracker.resolved_sink_node_id();
        if next == self.monitored_sink_node_id {
            return false;
        }
        self.monitored_sink_node_id = next;
        self.published_monitored_sink_node_id
            .store(next.unwrap_or(pw::constants::ID_ANY), Ordering::Release);
        self.refresh_matched_nodes();
        true
    }

    fn refresh_matched_nodes(&mut self) {
        self.matched_nodes.clear();
        match self.mode {
            LinkerMode::VirtualSink => {
                if let Some(vsink_id) = self.virtual_sink_node_id {
                    self.matched_nodes.insert(vsink_id, ());
                }
            }
            LinkerMode::DefaultSinkMonitor => {
                if let Some(msink_id) = self.monitored_sink_node_id {
                    self.matched_nodes.insert(msink_id, ());
                }
            }
            LinkerMode::AppStreams => {
                let matched_ids: Vec<u32> = self
                    .candidate_nodes
                    .values()
                    .filter(|n| self.node_matches(n))
                    .map(|n| n.node_id)
                    .collect();
                for id in matched_ids {
                    self.matched_nodes.insert(id, ());
                }
            }
        }
    }

    /// Computes declarative `(src_node_id, out_port_id, in_port_id)` links for all currently
    /// matched nodes against our capture stream's `FL`/`FR` input ports.
    fn compute_desired_links(&self) -> Vec<(u32, u32, u32)> {
        let Some(our_node_id) = self.our_node_id else {
            return Vec::new();
        };

        // Locate our capture stream's input_FL and input_FR ports
        let mut our_in_fl: Option<u32> = None;
        let mut our_in_fr: Option<u32> = None;
        for port in self.ports.values() {
            if port.node_id == our_node_id && !port.is_output {
                match port.channel {
                    AudioChannelKind::Fl => our_in_fl = Some(port.port_id),
                    AudioChannelKind::Fr => our_in_fr = Some(port.port_id),
                    _ => {
                        if our_in_fl.is_none() {
                            our_in_fl = Some(port.port_id);
                        } else if our_in_fr.is_none() {
                            our_in_fr = Some(port.port_id);
                        }
                    }
                }
            }
        }
        if our_in_fl.is_none() && our_in_fr.is_none() {
            return Vec::new();
        }

        let require_monitor = matches!(
            self.mode,
            LinkerMode::VirtualSink | LinkerMode::DefaultSinkMonitor
        );
        let mut desired: Vec<(u32, u32, u32)> = Vec::new();

        for &src_node_id in self.matched_nodes.keys() {
            let mut src_ports: Vec<&TrackedPort> = self
                .ports
                .values()
                .filter(|p| {
                    p.node_id == src_node_id && p.is_output && (!require_monitor || p.is_monitor)
                })
                .collect();
            if src_ports.is_empty() {
                continue;
            }
            if src_ports.len() == 1 {
                // Mono or single-port stream/sink: fan out to both FL and FR
                let out_pid = src_ports[0].port_id;
                if let Some(in_fl) = our_in_fl {
                    desired.push((src_node_id, out_pid, in_fl));
                }
                if let Some(in_fr) = our_in_fr {
                    desired.push((src_node_id, out_pid, in_fr));
                }
                continue;
            }

            let before_len = desired.len();
            for sp in &src_ports {
                match sp.channel {
                    AudioChannelKind::Fl => {
                        if let Some(in_fl) = our_in_fl {
                            desired.push((src_node_id, sp.port_id, in_fl));
                        }
                    }
                    AudioChannelKind::Fr => {
                        if let Some(in_fr) = our_in_fr {
                            desired.push((src_node_id, sp.port_id, in_fr));
                        }
                    }
                    AudioChannelKind::Mono => {
                        if let Some(in_fl) = our_in_fl {
                            desired.push((src_node_id, sp.port_id, in_fl));
                        }
                        if let Some(in_fr) = our_in_fr {
                            desired.push((src_node_id, sp.port_id, in_fr));
                        }
                    }
                    AudioChannelKind::Other => {}
                }
            }

            // Fallback for AUX0/AUX1 or unnamed stereo DAC monitor ports when no FL/FR/MONO exists
            if desired.len() == before_len && src_ports.len() >= 2 {
                src_ports.sort_by_key(|p| (p.aux_index.unwrap_or(u32::MAX), p.port_id));
                if let Some(in_fl) = our_in_fl {
                    desired.push((src_node_id, src_ports[0].port_id, in_fl));
                }
                if let Some(in_fr) = our_in_fr {
                    desired.push((src_node_id, src_ports[1].port_id, in_fr));
                }
            }
        }

        desired
    }

    fn reconcile_links(&mut self, core: &pw::core::CoreRc) {
        let Some(our_node_id) = self.our_node_id else {
            return;
        };

        let desired = self.compute_desired_links();

        // Declaratively prune stale links (e.g., after default output device switch or unmatched
        // client metadata update) so old sinks/apps never stay double-linked.
        self.active_links.retain(|&(out_pid, in_pid), _| {
            desired
                .iter()
                .any(|&(_, d_out, d_in)| d_out == out_pid && d_in == in_pid)
        });

        for (src_node_id, out_pid, in_pid) in desired {
            let key = (out_pid, in_pid);
            if self.active_links.contains_key(&key) {
                continue;
            }
            let props = properties! {
                "link.output.node" => src_node_id.to_string(),
                "link.output.port" => out_pid.to_string(),
                "link.input.node" => our_node_id.to_string(),
                "link.input.port" => in_pid.to_string(),
                "object.linger" => "false",
            };
            if let Ok(link) = core.create_object::<Link>("link-factory", &props) {
                self.active_links.insert(key, (src_node_id, link));
            }
        }

        self.publish_link_count();
    }

    fn is_virtual_sink_ready(&self) -> bool {
        self.virtual_sink_node_id.is_some() && self.active_links.len() >= 2
    }

    fn on_virtual_sink_global(&mut self, global_id: u32, node_name: Option<&str>) -> bool {
        if let Some(ref vsink) = self.virtual_sink_name {
            if node_name == Some(vsink.as_str()) && self.virtual_sink_node_id.is_none() {
                self.virtual_sink_node_id = Some(global_id);
                self.published_virtual_sink_node_id
                    .store(global_id, Ordering::Release);
                self.matched_nodes.insert(global_id, ());
                return true;
            }
        }
        false
    }

    fn on_global_remove(&mut self, id: u32) -> bool {
        self.clients.remove(&id);
        self.candidate_nodes.remove(&id);
        self.matched_nodes.remove(&id);
        self.ports.remove(&id);
        if self.virtual_sink_node_id == Some(id) {
            self.virtual_sink_node_id = None;
            self.published_virtual_sink_node_id
                .store(pw::constants::ID_ANY, Ordering::Release);
        }
        let sink_changed = if self.default_sink_tracker.on_node_removed(id) {
            self.sync_monitored_sink_selection()
        } else {
            false
        };
        if self.our_node_id == Some(id) {
            self.our_node_id = None;
        }
        self.active_links
            .retain(|&(out_pid, in_pid), &mut (src_node_id, _)| {
                out_pid != id && in_pid != id && src_node_id != id
            });
        self.publish_link_count();
        sink_changed
    }
}

struct AudioProducerState {
    accumulator: AudioQuantumAccumulator,
    pacer: AudioSilencePacer,
}

struct AudioStreamState {
    producer: Arc<Mutex<AudioProducerState>>,
    last_pcm_ns: Arc<AtomicU64>,
    s16_scratch: Vec<u8>,
    clock_base: Arc<MonotonicClockBase>,
    audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
    audio_notify: Arc<tokio::sync::Notify>,
    running: Arc<AtomicBool>,
    peak_permille: Arc<AtomicU32>,
    linker: (Rc<RefCell<DynamicLinkerState>>, pw::core::CoreRc),
}

const VIRTUAL_SINK_HOTPLUG_GUARD: Duration = Duration::from_millis(2500);
const VIRTUAL_SINK_RECONCILE_INTERVAL: Duration = Duration::from_millis(200);
const SILENCE_PACER_TICK_INTERVAL: Duration = Duration::from_millis(10);
const MAX_SILENCE_RING_DEPTH: usize = 32;
const RESTORE_SYNC_TIMEOUT: Duration = Duration::from_millis(500);

/// Pure routing policy logic shared by [`DefaultSinkRouter`] and deterministic unit tests.
#[derive(Debug)]
struct DefaultSinkPolicy {
    target_sink_name: String,
    saved_original_configured: Option<Option<String>>,
    saved_original_active: Option<String>,
    current_configured: Option<String>,
    current_active: Option<String>,
    metadata_synced: bool,
    sink_ready: bool,
    switched_to_virtual: bool,
    user_overrode_sink: bool,
    hotplug_guard_until: Option<std::time::Instant>,
}

impl Default for DefaultSinkPolicy {
    fn default() -> Self {
        Self::for_sink_name(THROWBEAM_VIRTUAL_SINK_NAME.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SinkMetadataWrites {
    set_configured: Option<Option<String>>,
    set_active: Option<String>,
}

impl DefaultSinkPolicy {
    fn for_sink_name(target_sink_name: String) -> Self {
        Self {
            target_sink_name,
            saved_original_configured: None,
            saved_original_active: None,
            current_configured: None,
            current_active: None,
            metadata_synced: false,
            sink_ready: false,
            switched_to_virtual: false,
            user_overrode_sink: false,
            hotplug_guard_until: None,
        }
    }

    fn is_current_target(&self, val: Option<&str>) -> bool {
        val.is_some_and(|v| v.contains(self.target_sink_name.as_str()))
    }

    fn is_ours(val: Option<&str>) -> bool {
        val.is_some_and(|v| {
            v.contains(THROWBEAM_VIRTUAL_SINK_NAME)
                || (v.contains("throwbeam_") && v.contains("_sink"))
        })
    }

    fn is_ours_or_target(&self, val: Option<&str>) -> bool {
        Self::is_ours(val) || self.is_current_target(val)
    }

    fn arm_hotplug_guard(&mut self, now: std::time::Instant) {
        self.hotplug_guard_until = Some(now + VIRTUAL_SINK_HOTPLUG_GUARD);
        self.user_overrode_sink = false;
    }

    fn on_property(&mut self, key: &str, value: Option<&str>, now: std::time::Instant) {
        match key {
            "default.configured.audio.sink" => {
                self.current_configured = value.map(String::from);
                if self.saved_original_configured.is_none() && !self.is_ours_or_target(value) {
                    self.saved_original_configured = Some(value.map(String::from));
                }
                if self.switched_to_virtual && !self.is_current_target(value) {
                    let in_guard = self.hotplug_guard_until.is_some_and(|until| now < until);
                    if !in_guard {
                        // User manually picked a different audio output in GNOME Sound Settings!
                        self.user_overrode_sink = true;
                    }
                }
            }
            "default.audio.sink" => {
                self.current_active = value.map(String::from);
                if self.saved_original_active.is_none() && !self.is_ours_or_target(value) {
                    if let Some(v) = value {
                        self.saved_original_active = Some(v.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    fn plan_reconcile(
        &mut self,
        now: std::time::Instant,
        force_active_sync: bool,
    ) -> SinkMetadataWrites {
        if !self.metadata_synced || !self.sink_ready || self.user_overrode_sink {
            return SinkMetadataWrites {
                set_configured: None,
                set_active: None,
            };
        }

        let target_json = format!("{{\"name\":\"{}\"}}", self.target_sink_name);
        let configured_is_ours = self.is_current_target(self.current_configured.as_deref());
        let active_is_ours = self.is_current_target(self.current_active.as_deref());

        let mut writes = SinkMetadataWrites {
            set_configured: None,
            set_active: None,
        };

        if !self.switched_to_virtual || !configured_is_ours {
            writes.set_configured = Some(Some(target_json.clone()));
            self.current_configured = Some(target_json.clone());
            if !self.switched_to_virtual {
                self.switched_to_virtual = true;
                if self.hotplug_guard_until.is_none() {
                    self.hotplug_guard_until = Some(now + VIRTUAL_SINK_HOTPLUG_GUARD);
                }
            }
        }

        if force_active_sync && !active_is_ours {
            if writes.set_configured.is_none() {
                writes.set_configured = Some(Some(target_json.clone()));
            }
            writes.set_active = Some(target_json.clone());
            self.current_active = Some(target_json);
        }

        writes
    }

    fn plan_restore(&mut self) -> Option<SinkMetadataWrites> {
        if !self.switched_to_virtual || self.user_overrode_sink {
            self.switched_to_virtual = false;
            return None;
        }
        let configured_still_ours = self.is_ours_or_target(self.current_configured.as_deref());
        let active_still_ours = self.is_ours_or_target(self.current_active.as_deref());
        if !configured_still_ours && !active_still_ours {
            self.switched_to_virtual = false;
            return None;
        }

        let restore_configured = self
            .saved_original_configured
            .as_ref()
            .and_then(|o| o.clone())
            .or_else(|| self.saved_original_active.clone());
        let restore_active = self
            .saved_original_active
            .clone()
            .or_else(|| restore_configured.clone());

        self.switched_to_virtual = false;
        Some(SinkMetadataWrites {
            set_configured: configured_still_ours.then_some(restore_configured),
            set_active: if active_still_ours {
                restore_active
            } else {
                None
            },
        })
    }
}

/// Tracks PipeWire's `"default"` metadata object (`default.configured.audio.sink` and
/// `default.audio.sink`) to switch system audio reliably onto ThrowBeam's virtual output sink
/// — surviving WirePlumber startup races and GNOME Mutter virtual-display (`Meta-0`) hotplugs —
/// while respecting manual user output switches and restoring the original sink cleanly on stop.
#[derive(Default)]
struct DefaultSinkRouter {
    /// Declared BEFORE `metadata` so `spa_hook_remove` always runs before `pw_proxy_destroy`.
    _listener: Option<MetadataListener>,
    metadata: Option<Metadata>,
    policy: DefaultSinkPolicy,
    pending_restore_sync: Option<pw::spa::utils::result::AsyncSeq>,
}

impl DefaultSinkRouter {
    fn for_sink_name(sink_name: String) -> Self {
        Self {
            _listener: None,
            metadata: None,
            policy: DefaultSinkPolicy::for_sink_name(sink_name),
            pending_restore_sync: None,
        }
    }

    fn apply_writes(meta: &Metadata, writes: SinkMetadataWrites) {
        if let Some(cfg_opt) = writes.set_configured {
            match cfg_opt {
                Some(ref val) => {
                    meta.set_property(
                        0,
                        "default.configured.audio.sink",
                        Some("Spa:String:JSON"),
                        Some(val),
                    );
                }
                None => {
                    meta.set_property(0, "default.configured.audio.sink", None, None);
                }
            }
        }
        if let Some(ref active_val) = writes.set_active {
            meta.set_property(
                0,
                "default.audio.sink",
                Some("Spa:String:JSON"),
                Some(active_val),
            );
        }
    }

    fn reconcile(&mut self, now: std::time::Instant, force_active_sync: bool) {
        if self.metadata.is_none() {
            return;
        }
        let writes = self.policy.plan_reconcile(now, force_active_sync);
        if let Some(ref meta) = self.metadata {
            Self::apply_writes(meta, writes);
        }
    }

    fn restore_if_still_virtual(&mut self) -> bool {
        let Some(writes) = self.policy.plan_restore() else {
            return false;
        };
        if let Some(ref meta) = self.metadata {
            Self::apply_writes(meta, writes);
            return true;
        }
        false
    }
}

/// Holds a read-only PipeWire `"default"` metadata binding for [`LinkerMode::DefaultSinkMonitor`].
#[derive(Default)]
struct ReadOnlyMetadataBinding {
    /// Declared BEFORE `metadata` so `spa_hook_remove` runs before `pw_proxy_destroy`.
    _listener: Option<MetadataListener>,
    metadata: Option<Metadata>,
}

fn build_capture_stream_properties(
    my_node_name: &str,
    node_latency: &str,
    use_virtual_sink: bool,
) -> pw::properties::PropertiesBox {
    if use_virtual_sink {
        properties! {
            *pw::keys::MEDIA_TYPE => "Audio",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Music",
            *pw::keys::APP_NAME => "ThrowBeam",
            *pw::keys::NODE_NAME => my_node_name,
            *pw::keys::NODE_DESCRIPTION => "ThrowBeam Audio",
            *pw::keys::NODE_LATENCY => node_latency,
            *pw::keys::NODE_DONT_RECONNECT => "true",
            "node.autoconnect" => "false",
            "resample.quality" => THROWBEAM_RESAMPLE_QUALITY,
        }
    } else {
        properties! {
            *pw::keys::MEDIA_TYPE => "Audio",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Music",
            *pw::keys::APP_NAME => "ThrowBeam",
            *pw::keys::NODE_NAME => my_node_name,
            *pw::keys::NODE_DESCRIPTION => "ThrowBeam Audio",
            *pw::keys::NODE_LATENCY => node_latency,
            *pw::keys::NODE_PASSIVE => "true",
            *pw::keys::NODE_DONT_RECONNECT => "true",
            "node.autoconnect" => "false",
            "resample.quality" => THROWBEAM_RESAMPLE_QUALITY,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_pw_audio_loop(
    config: StandaloneAudioCaptureConfig,
    clock_base: Arc<MonotonicClockBase>,
    audio_ring: Arc<ZeroCopyRingBuffer<AudioFrame, 64>>,
    audio_notify: Arc<tokio::sync::Notify>,
    quit_rx: pw::channel::Receiver<()>,
    reassert_rx: pw::channel::Receiver<()>,
    running: Arc<AtomicBool>,
    published_virtual_sink_node_id: Arc<AtomicU32>,
    published_monitored_sink_node_id: Arc<AtomicU32>,
    active_links: Arc<AtomicUsize>,
    telemetry_links: Option<Arc<AtomicU32>>,
    peak_permille: Arc<AtomicU32>,
    silence_frames_emitted: Arc<AtomicU64>,
    ready_tx: &mut Option<mpsc::SyncSender<Result<(), CoreError>>>,
) -> Result<(), CoreError> {
    let sample_rate = normalize_audio_sample_rate(config.sample_rate);
    let silence_pacing = config.silence_pacing;
    let virtual_sink_name = config.virtual_sink_name;
    let (linker_mode, matcher, virtual_sink_description) = match config.source {
        AudioCaptureSource::VirtualSink { description } => (
            LinkerMode::VirtualSink,
            AppAudioMatcher::from_target(&AudioIsolationTarget::SystemMix {
                mute_local_speakers: true,
            }),
            description,
        ),
        AudioCaptureSource::DefaultSinkMonitor => (
            LinkerMode::DefaultSinkMonitor,
            AppAudioMatcher::from_target(&AudioIsolationTarget::SystemMix {
                mute_local_speakers: false,
            }),
            None,
        ),
        AudioCaptureSource::PreMuteSystemMix => (
            LinkerMode::AppStreams,
            AppAudioMatcher::from_target(&AudioIsolationTarget::SystemMix {
                mute_local_speakers: false,
            }),
            None,
        ),
        AudioCaptureSource::IsolatedTarget(ref target) => (
            LinkerMode::AppStreams,
            AppAudioMatcher::from_target(target),
            None,
        ),
    };
    let use_virtual_sink = linker_mode == LinkerMode::VirtualSink;
    let is_default_sink_monitor = linker_mode == LinkerMode::DefaultSinkMonitor;
    let use_default_router = use_virtual_sink && config.manage_default_sink;

    let mainloop = pw::main_loop::MainLoopRc::new(None)
        .map_err(|e| CoreError::Capture(format!("PipeWire audio MainLoop::new failed: {e}")))?;
    let context = pw::context::ContextRc::new(&mainloop, None)
        .map_err(|e| CoreError::Capture(format!("PipeWire audio Context::new failed: {e}")))?;
    let core = context.connect_rc(None).map_err(|e| {
        CoreError::Capture(format!(
            "PipeWire audio connect failed (if inside snap, source scripts/dev-env.sh): {e}"
        ))
    })?;

    // When routing System Audio exclusively to ThrowBeam (`VirtualSink`), create a
    // native client-owned PipeWire virtual Audio/Sink with `monitor.channel-volumes = true` so:
    //  1. Laptop speakers stay silent (zero echo).
    //  2. GNOME volume keys & slider control the wireless speaker/TV audio volume directly.
    //  3. `object.linger = false` ensures the sink vanishes automatically on stop or crash.
    let _virtual_sink_node: Option<Node> = if use_virtual_sink {
        let desc = virtual_sink_description
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("ThrowBeam");
        // Deliberately omit `audio.rate` and `node.latency` on the virtual `support.null-audio-sink`
        // (matching `easyeffects_sink` best practices) so the sink adopts PipeWire's native graph
        // rate (`48 kHz`) and quantum (`1024` = `21.33 ms`) synchronously with zero fractional-block
        // resampling inside the sink and zero XRUN pressure on EasyEffects / Chromium DSP nodes.
        let sink_props = properties! {
            "factory.name" => "support.null-audio-sink",
            "node.name" => virtual_sink_name.as_str(),
            "node.description" => desc,
            "media.class" => "Audio/Sink",
            "audio.channels" => "2",
            "audio.position" => "FL,FR",
            "monitor.channel-volumes" => "true",
            "monitor.passthrough" => "true",
            "node.pause-on-idle" => "false",
            "object.linger" => "false",
        };
        let node = core
            .create_object::<Node>("adapter", &sink_props)
            .map_err(|e| {
                CoreError::Capture(format!(
                    "failed to create PipeWire virtual ThrowBeam audio sink: {e}"
                ))
            })?;
        Some(node)
    } else {
        None
    };

    let seq = CAPTURE_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let my_node_name = format!("throwbeam-audio-capture-{}-{seq}", std::process::id());

    // Strictly NO AUTOCONNECT and NO stream.capture.sink:
    //  - Explicit `"node.autoconnect" => "false"` prevents third-party DSP graph managers
    //    (such as EasyEffects) from writing stale `target.node = easyeffects_source` metadata
    //    onto our manually linked `ThrowBeam Audio` capture stream or logging
    //    `unknown resource <id> op:2` on cast teardown.
    //  - In virtual-sink mode, omit NODE_PASSIVE so our own null-audio-sink keeps ticking
    //    continuously (silence when nothing plays, mixed+volume-scaled audio when playing).
    //  - In default-sink-monitor, per-app, and pre-mute SystemMix modes, keep NODE_PASSIVE=true
    //    so we never force hardware DACs/headsets awake when desktop audio is idle.
    let node_latency = capture_node_latency_for_rate(sample_rate);
    let props = build_capture_stream_properties(&my_node_name, node_latency, use_virtual_sink);

    let stream = pw::stream::StreamBox::new(&core, "ThrowBeam Audio", props)
        .map_err(|e| CoreError::Capture(format!("PipeWire audio Stream::new failed: {e}")))?;

    let linker_rc = Rc::new(RefCell::new(DynamicLinkerState::new_with_mode(
        linker_mode,
        matcher,
        my_node_name,
        use_virtual_sink.then(|| virtual_sink_name.clone()),
        Arc::clone(&published_virtual_sink_node_id),
        Arc::clone(&published_monitored_sink_node_id),
        Arc::clone(&active_links),
        telemetry_links.clone(),
        Some(Arc::clone(&peak_permille)),
    )));

    let router_rc = Rc::new(RefCell::new(DefaultSinkRouter::for_sink_name(
        virtual_sink_name,
    )));
    let monitor_meta_rc = Rc::new(RefCell::new(ReadOnlyMetadataBinding::default()));

    let registry = core
        .get_registry_rc()
        .map_err(|e| CoreError::Capture(format!("PipeWire audio get_registry_rc failed: {e}")))?;
    let reg_for_cb = registry.clone();
    let state_add = Rc::clone(&linker_rc);
    let router_add = Rc::clone(&router_rc);
    let monitor_meta_add = Rc::clone(&monitor_meta_rc);
    let core_add = core.clone();
    let state_rm = Rc::clone(&linker_rc);
    let core_rm = core.clone();
    let _reg_listener = registry
        .add_listener_local()
        .global(move |global| {
            let Some(gprops) = global.props else {
                return;
            };
            if global.type_ == ObjectType::Metadata {
                if gprops.get("metadata.name") != Some("default") {
                    return;
                }
                if use_default_router && router_add.borrow().metadata.is_none() {
                    if let Ok(meta) = reg_for_cb.bind::<Metadata, _>(global) {
                        // Capture a `Weak` reference so `DefaultSinkRouter -> _listener -> closure`
                        // never forms a strong `Rc` cycle that leaks the PipeWire `Metadata` proxy!
                        let router_weak = Rc::downgrade(&router_add);
                        let listener = meta
                            .add_listener_local()
                            .property(move |subject, key, _ty, value| {
                                if subject == 0 {
                                    if let Some(k) = key {
                                        if let Some(router_rc) = router_weak.upgrade() {
                                            router_rc.borrow_mut().policy.on_property(
                                                k,
                                                value,
                                                std::time::Instant::now(),
                                            );
                                        }
                                    }
                                }
                                0
                            })
                            .register();
                        let mut r = router_add.borrow_mut();
                        r.metadata = Some(meta);
                        r._listener = Some(listener);
                    }
                } else if is_default_sink_monitor && monitor_meta_add.borrow().metadata.is_none() {
                    if let Ok(meta) = reg_for_cb.bind::<Metadata, _>(global) {
                        let linker_weak = Rc::downgrade(&state_add);
                        let core_meta = core_add.clone();
                        let listener = meta
                            .add_listener_local()
                            .property(move |subject, key, _ty, value| {
                                if subject == 0 {
                                    if let Some(linker_rc) = linker_weak.upgrade() {
                                        let mut st = linker_rc.borrow_mut();
                                        match key {
                                            Some("default.audio.sink") => {
                                                st.default_sink_tracker
                                                    .on_default_active_property(value);
                                            }
                                            Some("default.configured.audio.sink") => {
                                                st.default_sink_tracker
                                                    .on_default_configured_property(value);
                                            }
                                            _ => return 0,
                                        }
                                        if st.sync_monitored_sink_selection() {
                                            st.reconcile_links(&core_meta);
                                        }
                                    }
                                }
                                0
                            })
                            .register();
                        let mut m = monitor_meta_add.borrow_mut();
                        m.metadata = Some(meta);
                        m._listener = Some(listener);
                    }
                }
                return;
            }

            let mut sink_became_ready = false;
            {
                let mut st = state_add.borrow_mut();
                if global.type_ == ObjectType::Client {
                    let meta = ClientMeta {
                        sec_label: gprops
                            .get("pipewire.sec.label")
                            .filter(|s| !s.is_empty() && *s != "unconfined")
                            .map(String::from),
                        binary: gprops
                            .get("application.process.binary")
                            .filter(|s| !s.is_empty())
                            .map(String::from),
                        pid: gprops
                            .get("application.process.id")
                            .or_else(|| gprops.get("pipewire.sec.pid"))
                            .and_then(|s| s.parse::<u32>().ok()),
                    };
                    st.clients.insert(global.id, meta);
                    st.refresh_matched_nodes();
                    st.reconcile_links(&core_add);
                    sink_became_ready = use_default_router && st.is_virtual_sink_ready();
                } else if global.type_ == ObjectType::Node {
                    let node_name = gprops.get("node.name");
                    if node_name == Some(st.my_node_name.as_str()) {
                        st.our_node_id = Some(global.id);
                        st.reconcile_links(&core_add);
                        sink_became_ready = use_default_router && st.is_virtual_sink_ready();
                    } else if st.mode == LinkerMode::VirtualSink {
                        if st.on_virtual_sink_global(global.id, node_name) {
                            st.reconcile_links(&core_add);
                            sink_became_ready = use_default_router && st.is_virtual_sink_ready();
                        }
                    } else if st.mode == LinkerMode::DefaultSinkMonitor {
                        let media_class = gprops.get("media.class");
                        if matches!(media_class, Some("Audio/Sink" | "Audio/Duplex")) {
                            if let Some(name) = node_name.filter(|s| !s.is_empty()) {
                                let prio = gprops
                                    .get("priority.session")
                                    .and_then(|s| s.parse::<i32>().ok())
                                    .unwrap_or(0);
                                let is_duplex = media_class == Some("Audio/Duplex");
                                st.default_sink_tracker.on_sink_added(
                                    global.id,
                                    name.to_string(),
                                    prio,
                                    is_duplex,
                                );
                                if st.sync_monitored_sink_selection() {
                                    st.reconcile_links(&core_add);
                                }
                            }
                        }
                    } else if gprops.get("media.class") == Some("Stream/Output/Audio") {
                        let cand = CandidateNode {
                            node_id: global.id,
                            object_serial: gprops
                                .get("object.serial")
                                .and_then(|s| s.parse::<u64>().ok()),
                            client_id: gprops.get("client.id").and_then(|s| s.parse::<u32>().ok()),
                            pid: gprops
                                .get("application.process.id")
                                .and_then(|s| s.parse::<u32>().ok()),
                            app_name: gprops
                                .get("application.name")
                                .filter(|s| !s.is_empty())
                                .map(String::from),
                            binary: gprops
                                .get("application.process.binary")
                                .filter(|s| !s.is_empty())
                                .map(String::from),
                            node_name: node_name.map(String::from),
                            sec_label: gprops
                                .get("pipewire.sec.label")
                                .filter(|s| !s.is_empty() && *s != "unconfined")
                                .map(String::from),
                        };
                        let matched = st.node_matches(&cand);
                        st.candidate_nodes.insert(global.id, cand);
                        if matched {
                            st.matched_nodes.insert(global.id, ());
                            st.reconcile_links(&core_add);
                        }
                    }
                } else if global.type_ == ObjectType::Port {
                    let Some(node_id) = gprops.get("node.id").and_then(|s| s.parse::<u32>().ok())
                    else {
                        return;
                    };
                    let dir = gprops.get("port.direction").unwrap_or("");
                    let is_output = match dir {
                        "out" => true,
                        "in" => false,
                        _ => return,
                    };
                    let port_name = gprops.get("port.name");
                    let channel_prop = gprops.get("audio.channel");
                    let is_monitor = gprops.get("port.monitor") == Some("true")
                        || port_name.is_some_and(|n| n.starts_with("monitor_"));
                    let channel = classify_port_channel(channel_prop, port_name);
                    let aux_index = parse_aux_channel_index(channel_prop, port_name);
                    st.ports.insert(
                        global.id,
                        TrackedPort {
                            port_id: global.id,
                            node_id,
                            is_output,
                            is_monitor,
                            channel,
                            aux_index,
                        },
                    );
                    if Some(node_id) == st.our_node_id || st.matched_nodes.contains_key(&node_id) {
                        st.reconcile_links(&core_add);
                        sink_became_ready = use_default_router && st.is_virtual_sink_ready();
                    }
                }
            }
            if sink_became_ready {
                let mut r = router_add.borrow_mut();
                r.policy.sink_ready = true;
                r.reconcile(std::time::Instant::now(), false);
            }
        })
        .global_remove(move |id| {
            let mut st = state_rm.borrow_mut();
            if st.on_global_remove(id) {
                st.reconcile_links(&core_rm);
            }
        })
        .register();

    let need_metadata_sync = use_default_router || is_default_sink_monitor;
    let init_sync_1 = if need_metadata_sync {
        core.sync(0).ok()
    } else {
        None
    };
    let init_sync_2: Rc<RefCell<Option<pw::spa::utils::result::AsyncSeq>>> =
        Rc::new(RefCell::new(None));
    let core_done = core.clone();
    let router_done = Rc::clone(&router_rc);
    let linker_done = Rc::clone(&linker_rc);
    let ml_done = mainloop.downgrade();
    let ml_err = mainloop.downgrade();
    let running_err = Arc::clone(&running);
    let init_sync_2_cb = Rc::clone(&init_sync_2);
    let _core_listener = core
        .add_listener_local()
        .done(move |id, seq| {
            if id != pw::core::PW_ID_CORE {
                return;
            }
            let finish_metadata_sync = || {
                if use_default_router {
                    let now = std::time::Instant::now();
                    let sink_ready = linker_done.borrow().is_virtual_sink_ready();
                    let mut r = router_done.borrow_mut();
                    r.policy.metadata_synced = true;
                    r.policy.arm_hotplug_guard(now);
                    if sink_ready {
                        r.policy.sink_ready = true;
                    }
                    r.reconcile(now, false);
                }
                if is_default_sink_monitor {
                    let mut st = linker_done.borrow_mut();
                    st.default_sink_tracker.mark_metadata_synced();
                    if st.sync_monitored_sink_selection() {
                        st.reconcile_links(&core_done);
                    }
                }
            };

            if init_sync_1 == Some(seq) {
                if let Ok(seq2) = core_done.sync(0) {
                    *init_sync_2_cb.borrow_mut() = Some(seq2);
                } else {
                    finish_metadata_sync();
                }
                return;
            }
            if *init_sync_2_cb.borrow() == Some(seq) {
                *init_sync_2_cb.borrow_mut() = None;
                finish_metadata_sync();
                return;
            }
            if router_done.borrow().pending_restore_sync == Some(seq) {
                router_done.borrow_mut().pending_restore_sync = None;
                if let Some(ml) = ml_done.upgrade() {
                    ml.quit();
                }
            }
        })
        .error(move |id, _seq, res, _msg| {
            if id == pw::core::PW_ID_CORE
                && (res == -libc::EPIPE || res == -libc::ECONNRESET || res == -libc::ESHUTDOWN)
            {
                running_err.store(false, Ordering::Release);
                if let Some(ml) = ml_err.upgrade() {
                    ml.quit();
                }
            }
        })
        .register();

    let start_ns = clock_base.elapsed_ns();
    let last_pcm_ns = Arc::new(AtomicU64::new(start_ns));
    let producer = Arc::new(Mutex::new(AudioProducerState {
        accumulator: AudioQuantumAccumulator::with_sample_rate(sample_rate),
        pacer: AudioSilencePacer::new(sample_rate, start_ns, silence_pacing),
    }));

    let router_stream_state = Rc::clone(&router_rc);
    let ml_stream_err = mainloop.downgrade();
    let user_data = AudioStreamState {
        producer: Arc::clone(&producer),
        last_pcm_ns: Arc::clone(&last_pcm_ns),
        s16_scratch: Vec::with_capacity(16 * 1024),
        clock_base: Arc::clone(&clock_base),
        audio_ring: Arc::clone(&audio_ring),
        audio_notify: Arc::clone(&audio_notify),
        running: Arc::clone(&running),
        peak_permille: Arc::clone(&peak_permille),
        linker: (Rc::clone(&linker_rc), core.clone()),
    };

    let _listener = stream
        .add_local_listener_with_user_data(user_data)
        .state_changed(move |stream, state, _old, new_state| {
            if matches!(new_state, pw::stream::StreamState::Error(_)) {
                state.running.store(false, Ordering::Release);
                state.peak_permille.store(0, Ordering::Relaxed);
                if let Some(ml) = ml_stream_err.upgrade() {
                    ml.quit();
                }
                return;
            }
            if matches!(
                new_state,
                pw::stream::StreamState::Paused | pw::stream::StreamState::Streaming
            ) {
                let nid = stream.node_id();
                if nid != pw::constants::ID_ANY {
                    let (ref lrc, ref core) = state.linker;
                    let ready_now = {
                        let mut st = lrc.borrow_mut();
                        if st.our_node_id != Some(nid) {
                            st.our_node_id = Some(nid);
                            st.reconcile_links(core);
                        }
                        use_default_router && st.is_virtual_sink_ready()
                    };
                    if ready_now {
                        let mut r = router_stream_state.borrow_mut();
                        r.policy.sink_ready = true;
                        r.reconcile(std::time::Instant::now(), false);
                    }
                }
            }
        })
        .process(|stream, state| {
            if !state.running.load(Ordering::Relaxed) {
                return;
            }
            let mut pushed_any = false;
            let mut max_permille = 0u32;
            let mut saw_pcm = false;
            while let Some(mut pw_buf) = stream.dequeue_buffer() {
                let datas = pw_buf.datas_mut();
                if datas.is_empty() {
                    continue;
                }
                let chunk = datas[0].chunk();
                let chunk_flags = chunk.flags();
                let chunk_size = chunk.size() as usize;
                let chunk_offset = chunk.offset() as usize;
                if chunk_flags.contains(ChunkFlags::CORRUPTED) || chunk_size == 0 {
                    continue;
                }
                let Some(raw) = datas[0].data() else {
                    continue;
                };
                if chunk_offset.saturating_add(chunk_size) > raw.len() {
                    continue;
                }
                // Align to whole stereo F32LE frames (2 ch * 4 B = 8 B) so L/R never slips.
                let aligned_size = chunk_size & !7usize;
                if aligned_size == 0 {
                    continue;
                }
                let f32le_slice = &raw[chunk_offset..chunk_offset + aligned_size];

                // Convert 32-bit float PCM into bit-exact 0 dB S16LE (clamped above 0 dBFS)
                // outside the producer lock, computing instantaneous peak permille (0..=1000).
                let permille = convert_f32le_to_s16le_into(f32le_slice, &mut state.s16_scratch);
                if state.s16_scratch.is_empty() {
                    continue;
                }
                if permille > max_permille {
                    max_permille = permille;
                }
                saw_pcm = true;

                let now_pts = state.clock_base.elapsed_ns();
                state.last_pcm_ns.store(now_pts, Ordering::Relaxed);
                let ring = &state.audio_ring;
                let mut prod = state.producer.lock().unwrap_or_else(|e| e.into_inner());
                prod.pacer.on_pcm_received(now_pts);
                prod.accumulator
                    .push_bytes(&state.s16_scratch, now_pts, |frame| {
                        if ring.try_push(frame).is_ok() {
                            pushed_any = true;
                        }
                    });
            }
            if saw_pcm {
                state.peak_permille.store(max_permille, Ordering::Relaxed);
            }
            if pushed_any {
                state.audio_notify.notify_one();
            }
        })
        .register()
        .map_err(|e| {
            CoreError::Capture(format!("failed to register PipeWire audio listener: {e}"))
        })?;

    let format_bytes = build_audio_f32le_pod(sample_rate)?;
    let format_pod = Pod::from_bytes(&format_bytes).ok_or_else(|| {
        CoreError::Capture("serialized PipeWire audio format pod was invalid".to_string())
    })?;
    let mut params = [format_pod];

    // Strictly NO AUTOCONNECT: all audio routing is explicitly managed by our Registry linker!
    let flags = pw::stream::StreamFlags::MAP_BUFFERS | pw::stream::StreamFlags::RT_PROCESS;

    let connect_res = stream
        .connect(Direction::Input, None, flags, &mut params)
        .map_err(|e| CoreError::Capture(format!("PipeWire audio stream.connect failed: {e}")));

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

    let router_reassert = Rc::clone(&router_rc);
    let linker_reassert = Rc::clone(&linker_rc);
    let _reassert_attached = reassert_rx.attach(mainloop.loop_(), move |_| {
        if !use_default_router {
            return;
        }
        let has_vsink = linker_reassert.borrow().virtual_sink_node_id.is_some();
        let now = std::time::Instant::now();
        let mut r = router_reassert.borrow_mut();
        r.policy.arm_hotplug_guard(now);
        if has_vsink {
            r.policy.sink_ready = true;
        }
        r.reconcile(now, true);
    });

    let restore_deadline: Rc<RefCell<Option<std::time::Instant>>> = Rc::new(RefCell::new(None));

    let router_timer = Rc::clone(&router_rc);
    let linker_timer = Rc::clone(&linker_rc);
    let restore_deadline_timer = Rc::clone(&restore_deadline);
    let ml_reconcile = mainloop.downgrade();
    let reconcile_timer = if use_default_router {
        let timer = mainloop.loop_().add_timer(move |_expirations| {
            let has_vsink = linker_timer.borrow().virtual_sink_node_id.is_some();
            let mut r = router_timer.borrow_mut();
            if r.pending_restore_sync.is_some() {
                if restore_deadline_timer
                    .borrow()
                    .is_some_and(|dl| std::time::Instant::now() >= dl)
                {
                    r.pending_restore_sync = None;
                    if let Some(ml) = ml_reconcile.upgrade() {
                        ml.quit();
                    }
                }
                return;
            }
            if has_vsink {
                r.policy.sink_ready = true;
            }
            r.reconcile(std::time::Instant::now(), true);
        });
        let _ = timer.update_timer(
            Some(VIRTUAL_SINK_RECONCILE_INTERVAL),
            Some(VIRTUAL_SINK_RECONCILE_INTERVAL),
        );
        Some(timer)
    } else {
        None
    };

    let silence_timer = if silence_pacing.enabled {
        let running_sil = Arc::clone(&running);
        let clock_sil = Arc::clone(&clock_base);
        let last_pcm_sil = Arc::clone(&last_pcm_ns);
        let links_sil = Arc::clone(&active_links);
        let producer_sil = Arc::clone(&producer);
        let ring_sil = Arc::clone(&audio_ring);
        let notify_sil = Arc::clone(&audio_notify);
        let peak_sil = Arc::clone(&peak_permille);
        let sil_count = Arc::clone(&silence_frames_emitted);

        let unlinked_ns = silence_pacing
            .unlinked_idle_threshold
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        let linked_ns = silence_pacing
            .linked_idle_threshold
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        let vsink_ns = silence_pacing
            .virtual_sink_idle_threshold
            .as_nanos()
            .min(u64::MAX as u128) as u64;

        let timer = mainloop.loop_().add_timer(move |_expirations| {
            if !running_sil.load(Ordering::Acquire) {
                return;
            }
            let has_links = links_sil.load(Ordering::Relaxed) > 0;
            let threshold_ns = if use_virtual_sink {
                vsink_ns
            } else if has_links {
                linked_ns
            } else {
                unlinked_ns
            };
            let now_ns = clock_sil.elapsed_ns();
            let last_pcm = last_pcm_sil.load(Ordering::Relaxed);
            // Lock-free fast path: while live PipeWire PCM is flowing, never touch the mutex!
            if now_ns.saturating_sub(last_pcm) < threshold_ns {
                return;
            }

            let Ok(mut prod) = producer_sil.try_lock() else {
                return;
            };
            let due = prod.pacer.frames_due(now_ns, has_links, use_virtual_sink);
            if due == 0 {
                return;
            }

            peak_sil.store(0, Ordering::Relaxed);
            let mut pushed = 0u64;
            for _ in 0..due {
                if ring_sil.len() >= MAX_SILENCE_RING_DEPTH {
                    break;
                }
                prod.accumulator.emit_silence_frame(now_ns, |frame| {
                    if ring_sil.try_push(frame).is_ok() {
                        pushed += 1;
                    }
                });
            }
            if pushed > 0 {
                sil_count.fetch_add(pushed, Ordering::Relaxed);
                notify_sil.notify_one();
            }
        });
        let _ = timer.update_timer(
            Some(SILENCE_PACER_TICK_INTERVAL),
            Some(SILENCE_PACER_TICK_INTERVAL),
        );
        Some(timer)
    } else {
        None
    };

    let loop_weak = mainloop.downgrade();
    let router_quit = Rc::clone(&router_rc);
    let core_quit = core.clone();
    let running_quit = Arc::clone(&running);
    let restore_deadline_quit = Rc::clone(&restore_deadline);
    let _quit_attached = quit_rx.attach(mainloop.loop_(), move |_| {
        running_quit.store(false, Ordering::Release);
        let restored = router_quit.borrow_mut().restore_if_still_virtual();
        if restored {
            if let Ok(seq) = core_quit.sync(0) {
                router_quit.borrow_mut().pending_restore_sync = Some(seq);
                *restore_deadline_quit.borrow_mut() =
                    Some(std::time::Instant::now() + RESTORE_SYNC_TIMEOUT);
                return;
            }
        }
        if let Some(ml) = loop_weak.upgrade() {
            ml.quit();
        }
    });

    mainloop.run();

    running.store(false, Ordering::Release);

    // Explicitly stop timers/channels, disconnect the PipeWire stream (synchronously stopping
    // `RT_PROCESS` callbacks), detach listeners, and destroy child PipeWire proxies BEFORE `core`
    // disconnects so `pw.core` never logs `leaked proxy` or `unknown resource` during teardown.
    drop(silence_timer);
    drop(reconcile_timer);
    drop(_reassert_attached);
    drop(_quit_attached);
    let _ = stream.disconnect();
    drop(_listener);
    linker_rc.borrow_mut().active_links.clear();
    drop(stream);
    {
        let mut r = router_rc.borrow_mut();
        r._listener = None;
        r.metadata = None;
    }
    {
        let mut m = monitor_meta_rc.borrow_mut();
        m._listener = None;
        m.metadata = None;
    }
    drop(_core_listener);
    drop(_reg_listener);
    drop(registry);
    drop(_virtual_sink_node);

    published_virtual_sink_node_id.store(pw::constants::ID_ANY, Ordering::Release);
    published_monitored_sink_node_id.store(pw::constants::ID_ANY, Ordering::Release);
    active_links.store(0, Ordering::Relaxed);
    peak_permille.store(0, Ordering::Relaxed);
    if let Some(ref tl) = telemetry_links {
        tl.store(0, Ordering::Relaxed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audio_quantum_accumulator_slices_variable_chunks_into_exact_1408b() {
        let mut acc = AudioQuantumAccumulator::new();
        let mut emitted = Vec::new();

        let sizes = [1024usize, 2048, 4096, 37, 1408 - 37];
        let mut total_in = 0usize;
        for (idx, &sz) in sizes.iter().enumerate() {
            let buf = vec![(idx as u8).wrapping_add(1); sz];
            total_in += sz;
            acc.push_bytes(&buf, (idx as u64) * 10_000_000, |f| emitted.push(f));
        }

        let expected_frames = total_in / RAW_PCM_FRAME_BYTES;
        let expected_rem = total_in % RAW_PCM_FRAME_BYTES;
        assert_eq!(emitted.len(), expected_frames);
        assert_eq!(acc.buffered_bytes(), expected_rem);
        for (i, f) in emitted.iter().enumerate() {
            assert_eq!(f.sequence, i as u64);
            assert_eq!(f.sample_rate, 44_100);
            assert_eq!(f.channels, 2);
            assert_eq!(f.samples_per_channel, 352);
            assert_eq!(f.payload.len(), RAW_PCM_FRAME_BYTES);
            assert_eq!(f.format, AudioFormat::PcmS16Le);
        }
    }

    #[test]
    fn test_compute_pcm_s16le_peak_permille_extremes_and_odd_tails() {
        assert_eq!(compute_pcm_s16le_peak_permille(&[0u8; 64]), 0);

        // Full-scale i16::MIN (-32768) inside a 32-byte SIMD block + odd tail byte
        let mut min_buf = vec![0u8; 71];
        min_buf[26..28].copy_from_slice(&i16::MIN.to_le_bytes());
        assert_eq!(compute_pcm_s16le_peak_permille(&min_buf), 1000);

        // Half-scale sample in remainder tail (< 32 bytes)
        let mut half_buf = vec![0u8; 18];
        half_buf[14..16].copy_from_slice(&16_384i16.to_le_bytes());
        assert_eq!(compute_pcm_s16le_peak_permille(&half_buf), 500);
    }

    #[test]
    fn test_audio_format_pod_serializes_44100_s16le_stereo() {
        let bytes = build_audio_44k1_s16le_pod().expect("serialize audio pod");
        let pod = Pod::from_bytes(&bytes).expect("valid pod");
        let mut parsed = AudioInfoRaw::new();
        parsed.parse(pod).expect("parse audio pod");
        assert_eq!(parsed.format(), SpaAudioFormat::S16LE);
        assert_eq!(parsed.rate(), 44_100);
        assert_eq!(parsed.channels(), 2);
    }

    #[test]
    fn test_f32le_capture_pod_quantum_and_linear_unity_conversion() {
        // 1. Live capture stream supports both native 48 kHz (zero resample) and 44.1 kHz F32LE stereo
        let bytes_48k = build_audio_f32le_pod(48_000).expect("serialize 48k f32le audio pod");
        let pod_48k = Pod::from_bytes(&bytes_48k).expect("valid 48k f32le pod");
        let mut parsed_48k = AudioInfoRaw::new();
        parsed_48k.parse(pod_48k).expect("parse 48k f32le pod");
        assert_eq!(parsed_48k.format(), SpaAudioFormat::F32LE);
        assert_eq!(parsed_48k.rate(), 48_000);
        assert_eq!(parsed_48k.channels(), 2);

        let bytes_44k1 = build_audio_44k1_f32le_pod().expect("serialize 44.1k f32le audio pod");
        let pod_44k1 = Pod::from_bytes(&bytes_44k1).expect("valid 44.1k f32le pod");
        let mut parsed_44k1 = AudioInfoRaw::new();
        parsed_44k1.parse(pod_44k1).expect("parse 44.1k f32le pod");
        assert_eq!(parsed_44k1.format(), SpaAudioFormat::F32LE);
        assert_eq!(parsed_44k1.rate(), 44_100);
        assert_eq!(parsed_44k1.channels(), 2);

        // 2. Capture latency "1024/48000" (native 1:1) and "1024/44100" both map to >= 1024 samples
        //    at 48 kHz so PipeWire never snaps easyeffects_sink down to 256/48000 (5.33 ms) quanta.
        assert_eq!(capture_node_latency_for_rate(48_000), "1024/48000");
        assert_eq!(capture_node_latency_for_rate(44_100), "1024/44100");
        for lat in [
            THROWBEAM_CAPTURE_NODE_LATENCY_48K,
            THROWBEAM_CAPTURE_NODE_LATENCY_44K1,
        ] {
            let (num_s, den_s) = lat.split_once('/').expect("N/R latency fraction");
            let n: u64 = num_s.parse().expect("latency num");
            let r: u64 = den_s.parse().expect("latency rate");
            let mapped_48k = (n * 48_000) / r;
            assert!(
                mapped_48k >= 1024,
                "capture node.latency {lat} must map to >= 1024 samples at 48 kHz (got {mapped_48k})"
            );
        }
        assert_eq!(THROWBEAM_RESAMPLE_QUALITY, "10");

        // 3. 100% linear unity conversion across the ENTIRE [-1.0, +1.0] (<= 0 dBFS) range
        //    (0.00% distortion, zero soft-knee bending above 0.9375) + safe saturation for |x| > 1.0!
        assert_eq!(linear_f32_to_s16(0.0), 0);
        assert_eq!(linear_f32_to_s16(0.5), 16_384);
        assert_eq!(linear_f32_to_s16(-0.5), -16_384);
        assert_eq!(
            linear_f32_to_s16(0.9375),
            (0.9375f32 * 32_767.0).round() as i16
        );
        assert_eq!(linear_f32_to_s16(0.95), 31_129);
        assert_eq!(linear_f32_to_s16(-0.95), -31_129);
        assert_eq!(linear_f32_to_s16(0.99), (0.99f32 * 32_767.0).round() as i16);
        assert_eq!(linear_f32_to_s16(1.0), 32_767);
        assert_eq!(linear_f32_to_s16(-1.0), -32_767);
        assert_eq!(linear_f32_to_s16(1.25), 32_767);
        assert_eq!(linear_f32_to_s16(-1.25), -32_768);
        assert_eq!(linear_f32_to_s16(f32::NAN), 0);
        assert_eq!(linear_f32_to_s16(f32::INFINITY), 32_767);
        assert_eq!(linear_f32_to_s16(f32::NEG_INFINITY), -32_768);

        // Verify bit-for-bit roundtrip identity across every integer in -32767..=32767
        for k in -32_767i16..=32_767i16 {
            let f = f32::from(k) / 32_767.0;
            assert_eq!(linear_f32_to_s16(f), k, "non-linear error at k={k}");
        }

        // 4. Scratch conversion reuses pre-allocated buffer capacity with zero reallocations.
        let mut scratch = Vec::with_capacity(64);
        let ptr_before = scratch.as_ptr();
        let mut raw_f32 = Vec::with_capacity(32);
        for &v in &[0.0f32, 0.25, -0.5, 1.20, -1.20, 0.125, -0.125, 0.0] {
            raw_f32.extend_from_slice(&v.to_le_bytes());
        }
        let peak = convert_f32le_to_s16le_into(&raw_f32, &mut scratch);
        assert_eq!(scratch.len(), 16);
        assert_eq!(scratch.as_ptr(), ptr_before);
        assert_eq!(peak, 1000, "clamped >0 dBFS peak must report 1000 permille");
    }

    #[test]
    fn test_resolve_isolation_target_serial_and_deduplication_with_snap_labels() {
        let targets = vec![
            PipeWireAudioTarget {
                object_serial: 412,
                node_id: 68,
                pid: Some(12345),
                app_name: "Firefox".to_string(),
                binary: Some("firefox-bin".to_string()),
                node_name: "Firefox".to_string(),
                sec_label: Some("snap.firefox.firefox".to_string()),
            },
            PipeWireAudioTarget {
                object_serial: 418,
                node_id: 69,
                pid: Some(12345),
                app_name: "firefox".to_string(),
                binary: Some("firefox-bin".to_string()),
                node_name: "Firefox-Tab-2".to_string(),
                sec_label: Some("snap.firefox.firefox".to_string()),
            },
            PipeWireAudioTarget {
                object_serial: 519,
                node_id: 79,
                pid: Some(67890),
                app_name: "Spotify".to_string(),
                binary: Some("spotify".to_string()),
                node_name: "spotify".to_string(),
                sec_label: None,
            },
        ];

        // Deduplication merges multi-tab Firefox nodes into one tray item
        let deduped = deduplicate_audio_targets(&targets);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].app_name, "Firefox");
        assert_eq!(deduped[1].app_name, "Spotify");

        // Matcher matches by Snap pipewire.sec.label, PID, app_name, and binary
        let snap_matcher =
            AppAudioMatcher::from_target(&AudioIsolationTarget::ApplicationProcess {
                pid: 0,
                binary_name: Some("snap.firefox".to_string()),
            });
        assert!(snap_matcher.matches_target(&targets[0]));
        assert!(snap_matcher.matches_target(&targets[1]));
        assert!(!snap_matcher.matches_target(&targets[2]));

        assert_eq!(
            resolve_isolation_target_serial(
                &AudioIsolationTarget::SystemMix {
                    mute_local_speakers: false
                },
                &targets
            )
            .expect("system mix"),
            None
        );
        assert_eq!(
            resolve_isolation_target_serial(
                &AudioIsolationTarget::ApplicationProcess {
                    pid: 12345,
                    binary_name: None,
                },
                &targets
            )
            .expect("by pid"),
            Some(412)
        );
        assert_eq!(
            resolve_isolation_target_serial(
                &AudioIsolationTarget::ApplicationProcess {
                    pid: 0,
                    binary_name: Some("spot".to_string()),
                },
                &targets
            )
            .expect("by name"),
            Some(519)
        );
    }

    #[test]
    fn test_classify_port_channel_handles_stereo_and_mono() {
        assert_eq!(
            classify_port_channel(Some("FL"), Some("output_FL")),
            AudioChannelKind::Fl
        );
        assert_eq!(
            classify_port_channel(Some("FR"), Some("output_FR")),
            AudioChannelKind::Fr
        );
        assert_eq!(
            classify_port_channel(Some("MONO"), Some("output_MONO")),
            AudioChannelKind::Mono
        );
        assert_eq!(
            classify_port_channel(None, Some("output_0")),
            AudioChannelKind::Fl
        );
        assert_eq!(
            classify_port_channel(None, Some("output_1")),
            AudioChannelKind::Fr
        );
    }

    static SIM_SINK_SEQ: AtomicU64 = AtomicU64::new(1);

    /// Spawns a private low-priority `support.null-audio-sink` (`priority.session = 1`,
    /// `priority.driver = 1`, `object.linger = false`) in RAM and waits until its `playback`
    /// ports are registered on the PipeWire graph before returning, so simulated browser test
    /// streams run 100% silently without ever touching `easyeffects_sink`, `throwbeam_virtual_sink`,
    /// or hardware speakers.
    fn spawn_ephemeral_null_sink(
        sink_name: &str,
    ) -> Result<(pw::channel::Sender<()>, JoinHandle<()>), CoreError> {
        let sink_name = sink_name.to_string();
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), CoreError>>(1);
        let handle = thread::Builder::new()
            .name("throwbeam-sim-null-sink-pw".to_string())
            .spawn(move || {
                pw::init();
                let res = (|| -> Result<(), CoreError> {
                    let mainloop = pw::main_loop::MainLoopRc::new(None)
                        .map_err(|e| CoreError::Capture(format!("sim sink ml: {e}")))?;
                    let context = pw::context::ContextRc::new(&mainloop, None)
                        .map_err(|e| CoreError::Capture(format!("sim sink ctx: {e}")))?;
                    let core = context
                        .connect_rc(None)
                        .map_err(|e| CoreError::Capture(format!("sim sink connect: {e}")))?;

                    let sink_props = properties! {
                        "factory.name" => "support.null-audio-sink",
                        "node.name" => sink_name.as_str(),
                        "node.description" => "ThrowBeam Isolated Test Sink",
                        "media.class" => "Audio/Sink",
                        "audio.channels" => "2",
                        "audio.position" => "FL,FR",
                        "priority.session" => "1",
                        "priority.driver" => "1",
                        "node.pause-on-idle" => "false",
                        "object.linger" => "false",
                    };
                    let _sink_node = core
                        .create_object::<Node>("adapter", &sink_props)
                        .map_err(|e| CoreError::Capture(format!("sim null sink create: {e}")))?;

                    let registry = core
                        .get_registry_rc()
                        .map_err(|e| CoreError::Capture(format!("sim sink reg: {e}")))?;
                    let sink_node_id: Rc<RefCell<Option<u32>>> = Rc::new(RefCell::new(None));
                    let in_ports = Rc::new(RefCell::new(0u32));
                    let ready_cell = Rc::new(RefCell::new(Some(ready_tx.clone())));
                    let sink_name_cb = sink_name.clone();
                    let core_for_reg = core.clone();
                    let sync_after_ports: Rc<RefCell<Option<pw::spa::utils::result::AsyncSeq>>> =
                        Rc::new(RefCell::new(None));
                    let sync_for_reg = Rc::clone(&sync_after_ports);

                    let _reg_listener = registry
                        .add_listener_local()
                        .global(move |global| {
                            let Some(gprops) = global.props else {
                                return;
                            };
                            if global.type_ == ObjectType::Node
                                && gprops.get("node.name") == Some(sink_name_cb.as_str())
                            {
                                *sink_node_id.borrow_mut() = Some(global.id);
                            } else if global.type_ == ObjectType::Port
                                && gprops.get("port.direction") == Some("in")
                            {
                                let port_nid =
                                    gprops.get("node.id").and_then(|s| s.parse::<u32>().ok());
                                if port_nid.is_some() && port_nid == *sink_node_id.borrow() {
                                    let mut cnt = in_ports.borrow_mut();
                                    *cnt += 1;
                                    if *cnt >= 2 && sync_for_reg.borrow().is_none() {
                                        if let Ok(seq) = core_for_reg.sync(0) {
                                            *sync_for_reg.borrow_mut() = Some(seq);
                                        }
                                    }
                                }
                            }
                        })
                        .register();

                    let ready_done = Rc::clone(&ready_cell);
                    let sync_for_done = Rc::clone(&sync_after_ports);
                    let _core_listener = core
                        .add_listener_local()
                        .done(move |id, seq| {
                            if id == pw::core::PW_ID_CORE && *sync_for_done.borrow() == Some(seq) {
                                if let Some(tx) = ready_done.borrow_mut().take() {
                                    let _ = tx.send(Ok(()));
                                }
                            }
                        })
                        .register();

                    let ml_weak = mainloop.downgrade();
                    let _q = quit_rx.attach(mainloop.loop_(), move |_| {
                        if let Some(ml) = ml_weak.upgrade() {
                            ml.quit();
                        }
                    });
                    mainloop.run();
                    Ok(())
                })();
                if let Err(e) = res {
                    let _ = ready_tx.send(Err(e));
                }
            })
            .map_err(|e| CoreError::Capture(format!("spawn sim null sink thread: {e}")))?;

        match ready_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(Ok(())) => {
                // Brief settle so WirePlumber's object manager also ingests the private sink
                // before `StreamBox::connect` evaluates `target.object`.
                thread::sleep(Duration::from_millis(20));
                Ok((quit_tx, handle))
            }
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = quit_tx.send(());
                let _ = handle.join();
                Err(CoreError::Capture(
                    "sim null sink startup timeout".to_string(),
                ))
            }
        }
    }

    /// Spawns a temporary PipeWire `Stream/Output/Audio` playback node with the given
    /// `application.name` outputting a 440 Hz sine wave into an isolated private null sink
    /// (zero audible output on speakers or active ThrowBeam casts) until its quit channel fires.
    fn spawn_sim_browser_playback_stream(
        app_name: &str,
    ) -> Result<(pw::channel::Sender<()>, JoinHandle<()>), CoreError> {
        let seq = SIM_SINK_SEQ.fetch_add(1, Ordering::Relaxed);
        let sim_sink_name = format!("throwbeam_sim_null_{}_{seq}", std::process::id());
        let (sink_quit_tx, sink_handle) = spawn_ephemeral_null_sink(&sim_sink_name)?;
        match spawn_sim_browser_playback_stream_targeted(app_name, Some(&sim_sink_name)) {
            Ok((stream_quit_tx, stream_handle)) => {
                let joined_handle = thread::Builder::new()
                    .name("throwbeam-sim-browser-guard".to_string())
                    .spawn(move || {
                        // Always tear down the playback stream FIRST while the private null sink
                        // is still alive, then tear down the private null sink.
                        let _ = stream_handle.join();
                        let _ = sink_quit_tx.send(());
                        let _ = sink_handle.join();
                    })
                    .map_err(|e| CoreError::Capture(format!("spawn sim guard: {e}")))?;
                Ok((stream_quit_tx, joined_handle))
            }
            Err(e) => {
                let _ = sink_quit_tx.send(());
                let _ = sink_handle.join();
                Err(e)
            }
        }
    }

    /// Spawns a default-routed playback stream (ONLY used by `test_live_virtual_sink_default_routing_and_restore`
    /// when verified that no live cast owns `throwbeam_virtual_sink`, to test automatic stream migration).
    fn spawn_sim_browser_playback_stream_default_routed(
        app_name: &str,
    ) -> Result<(pw::channel::Sender<()>, JoinHandle<()>), CoreError> {
        spawn_sim_browser_playback_stream_targeted(app_name, None)
    }

    fn spawn_sim_browser_playback_stream_targeted(
        app_name: &str,
        target_sink: Option<&str>,
    ) -> Result<(pw::channel::Sender<()>, JoinHandle<()>), CoreError> {
        let app_name = app_name.to_string();
        let target_sink = target_sink.map(String::from);
        let (quit_tx, quit_rx) = pw::channel::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), CoreError>>(1);
        let handle = thread::Builder::new()
            .name("throwbeam-sim-browser-pw".to_string())
            .spawn(move || {
                pw::init();
                let res = (|| -> Result<(), CoreError> {
                    let mainloop = pw::main_loop::MainLoopRc::new(None)
                        .map_err(|e| CoreError::Capture(format!("sim ml: {e}")))?;
                    let context = pw::context::ContextRc::new(&mainloop, None)
                        .map_err(|e| CoreError::Capture(format!("sim ctx: {e}")))?;
                    let core = context
                        .connect_rc(None)
                        .map_err(|e| CoreError::Capture(format!("sim connect: {e}")))?;
                    let props = if let Some(ref sink_name) = target_sink {
                        properties! {
                            *pw::keys::MEDIA_TYPE => "Audio",
                            *pw::keys::MEDIA_CATEGORY => "Playback",
                            *pw::keys::MEDIA_ROLE => "Music",
                            *pw::keys::APP_NAME => app_name.as_str(),
                            *pw::keys::NODE_NAME => app_name.as_str(),
                            *pw::keys::NODE_DONT_RECONNECT => "true",
                            "media.class" => "Stream/Output/Audio",
                            "target.object" => sink_name.as_str(),
                            "node.dont-move" => "true",
                        }
                    } else {
                        properties! {
                            *pw::keys::MEDIA_TYPE => "Audio",
                            *pw::keys::MEDIA_CATEGORY => "Playback",
                            *pw::keys::MEDIA_ROLE => "Music",
                            *pw::keys::APP_NAME => app_name.as_str(),
                            *pw::keys::NODE_NAME => app_name.as_str(),
                            "media.class" => "Stream/Output/Audio",
                        }
                    };
                    let stream = pw::stream::StreamBox::new(&core, &app_name, props)
                        .map_err(|e| CoreError::Capture(format!("sim stream: {e}")))?;
                    let mut phase = 0.0f64;
                    let _listener = stream
                        .add_local_listener_with_user_data(())
                        .process(move |stream, _| {
                            let Some(mut buf) = stream.dequeue_buffer() else {
                                return;
                            };
                            let datas = buf.datas_mut();
                            if datas.is_empty() {
                                return;
                            }
                            let stride = 4usize; // 2ch * S16LE
                            let max_frames =
                                datas[0].data().map_or(0, |d| d.len() / stride).min(512);
                            if let Some(slice) = datas[0].data() {
                                for i in 0..max_frames {
                                    let sample =
                                        ((phase * std::f64::consts::TAU).sin() * 12000.0) as i16;
                                    phase = (phase + 440.0 / 44100.0) % 1.0;
                                    let b = sample.to_le_bytes();
                                    let off = i * stride;
                                    slice[off..off + 2].copy_from_slice(&b);
                                    slice[off + 2..off + 4].copy_from_slice(&b);
                                }
                            }
                            let chunk = datas[0].chunk_mut();
                            *chunk.offset_mut() = 0;
                            *chunk.stride_mut() = stride as i32;
                            *chunk.size_mut() = (max_frames * stride) as u32;
                        })
                        .register()
                        .map_err(|e| CoreError::Capture(format!("sim listener: {e}")))?;

                    let pod_bytes = build_audio_44k1_s16le_pod()?;
                    let pod = Pod::from_bytes(&pod_bytes)
                        .ok_or_else(|| CoreError::Capture("sim pod invalid".to_string()))?;
                    let mut params = [pod];
                    stream
                        .connect(
                            Direction::Output,
                            None,
                            pw::stream::StreamFlags::AUTOCONNECT
                                | pw::stream::StreamFlags::MAP_BUFFERS
                                | pw::stream::StreamFlags::RT_PROCESS,
                            &mut params,
                        )
                        .map_err(|e| CoreError::Capture(format!("sim connect stream: {e}")))?;

                    let _ = ready_tx.send(Ok(()));
                    let ml_weak = mainloop.downgrade();
                    let _q = quit_rx.attach(mainloop.loop_(), move |_| {
                        if let Some(ml) = ml_weak.upgrade() {
                            ml.quit();
                        }
                    });
                    mainloop.run();
                    Ok(())
                })();
                if let Err(e) = res {
                    let _ = ready_tx.send(Err(e));
                }
            })
            .map_err(|e| CoreError::Capture(format!("spawn sim browser thread: {e}")))?;

        match ready_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(Ok(())) => Ok((quit_tx, handle)),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = quit_tx.send(());
                let _ = handle.join();
                Err(CoreError::Capture("sim browser stream timeout".to_string()))
            }
        }
    }

    #[test]
    fn test_live_dynamic_per_app_relink_across_ephemeral_browser_streams() {
        let _sink_lock = DEFAULT_SINK_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Skip gracefully in headless CI / sandbox where PipeWire daemon is unavailable.
        if list_audio_targets().is_err() {
            eprintln!(
                "[skip] live PipeWire dynamic per-app linker test skipped (daemon unavailable)"
            );
            return;
        }

        let sim_app = format!("ThrowBeam-Sim-Browser-{}", std::process::id());
        let clock = Arc::new(MonotonicClockBase::now());
        let ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let notify = Arc::new(tokio::sync::Notify::new());

        // Start isolated per-app capture BEFORE any matching stream exists (must NOT fail or leak!)
        let mut capture = PipeWireAudioCapture::start(
            AudioIsolationTarget::ApplicationProcess {
                pid: 0,
                binary_name: Some(sim_app.to_ascii_lowercase()),
            },
            Arc::clone(&clock),
            Arc::clone(&ring),
            Arc::clone(&notify),
        )
        .expect("start isolated capture with zero initial streams");

        thread::sleep(Duration::from_millis(150));
        assert_eq!(
            capture.active_link_count(),
            0,
            "isolated capture must have 0 links when target app has no active streams"
        );
        assert!(
            ring.try_pop().is_none(),
            "isolated capture must not capture mic or desktop mix when target app is silent"
        );

        // Phase 1: Spawn simulated browser tab #1 -> expect dynamic links & audio packets climbing
        let (q1, h1) =
            spawn_sim_browser_playback_stream(&sim_app).expect("spawn simulated browser stream #1");
        let mut phase1_frames = 0u64;
        let deadline1 = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline1 && phase1_frames < 15 {
            while ring.try_pop().is_some() {
                phase1_frames += 1;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            capture.active_link_count() >= 2,
            "expected >= 2 dynamic FL/FR links for stream #1, got {}",
            capture.active_link_count()
        );
        assert!(
            phase1_frames >= 10,
            "expected >= 10 audio frames from stream #1, got {phase1_frames}"
        );

        // Destroy stream #1 (simulating browser tab close / seek churn) -> links must prune to 0
        let _ = q1.send(());
        let _ = h1.join();
        let prune_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < prune_deadline && capture.active_link_count() > 0 {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            capture.active_link_count(),
            0,
            "links must prune cleanly when stream #1 is destroyed"
        );
        while ring.try_pop().is_some() {}

        // Phase 2: Spawn brand new stream #2 with same application.name -> must auto-relink & stream!
        let (q2, h2) =
            spawn_sim_browser_playback_stream(&sim_app).expect("spawn simulated browser stream #2");
        let mut phase2_frames = 0u64;
        let deadline2 = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline2 && phase2_frames < 15 {
            while ring.try_pop().is_some() {
                phase2_frames += 1;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            capture.active_link_count() >= 2,
            "expected >= 2 dynamic FL/FR links after stream #2 relink, got {}",
            capture.active_link_count()
        );
        assert!(
            phase2_frames >= 10,
            "expected >= 10 audio frames after stream #2 relink, got {phase2_frames}"
        );

        let _ = q2.send(());
        let _ = h2.join();
        capture.stop();
    }

    #[test]
    fn test_live_system_mix_pre_mute_links_multiple_concurrent_streams() {
        let _sink_lock = DEFAULT_SINK_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if list_audio_targets().is_err() {
            eprintln!("[skip] live PipeWire SystemMix test skipped (daemon unavailable)");
            return;
        }

        let app_a = format!("ThrowBeam-SysMix-A-{}", std::process::id());
        let app_b = format!("ThrowBeam-SysMix-B-{}", std::process::id());
        let clock = Arc::new(MonotonicClockBase::now());
        let ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let notify = Arc::new(tokio::sync::Notify::new());

        let mut capture = PipeWireAudioCapture::start(
            AudioIsolationTarget::SystemMix {
                mute_local_speakers: false,
            },
            Arc::clone(&clock),
            Arc::clone(&ring),
            Arc::clone(&notify),
        )
        .expect("start SystemMix pre-mute capture");

        let (qa, ha) = spawn_sim_browser_playback_stream(&app_a).expect("spawn stream A");
        let (qb, hb) = spawn_sim_browser_playback_stream(&app_b).expect("spawn stream B");

        let mut frames = 0u64;
        let mut max_peak = 0u32;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline && (frames < 15 || max_peak == 0) {
            while ring.try_pop().is_some() {
                frames += 1;
            }
            max_peak = max_peak.max(capture.peak_level_permille());
            thread::sleep(Duration::from_millis(20));
        }

        assert!(
            capture.active_link_count() >= 4,
            "SystemMix must dynamically link both concurrent playback streams (>= 4 FL/FR links), got {}",
            capture.active_link_count()
        );
        assert!(
            frames >= 10,
            "SystemMix must capture audio frames pre-mute even if hardware speakers are muted, got {frames}"
        );
        assert!(
            max_peak > 50,
            "SystemMix must report non-zero PCM peak level from live sine streams, got {max_peak}"
        );

        let _ = qa.send(());
        let _ = qb.send(());
        let _ = ha.join();
        let _ = hb.join();
        capture.stop();
    }

    /// Queries `"default.configured.audio.sink"` and whether a live `throwbeam_virtual_sink`
    /// already exists on the PipeWire graph (so live tests never disrupt an active user cast).
    fn query_default_configured_sink() -> Result<(Option<String>, bool), CoreError> {
        let (tx, rx) = mpsc::sync_channel::<Result<(Option<String>, bool), CoreError>>(1);
        let handle = thread::Builder::new()
            .name("throwbeam-pw-query-default-sink".to_string())
            .spawn(move || {
                pw::init();
                let res = (|| -> Result<(Option<String>, bool), CoreError> {
                    let mainloop = pw::main_loop::MainLoopRc::new(None)
                        .map_err(|e| CoreError::Capture(format!("ml: {e}")))?;
                    let context = pw::context::ContextRc::new(&mainloop, None)
                        .map_err(|e| CoreError::Capture(format!("ctx: {e}")))?;
                    let core = context
                        .connect_rc(None)
                        .map_err(|e| CoreError::Capture(format!("connect: {e}")))?;
                    let registry = core
                        .get_registry_rc()
                        .map_err(|e| CoreError::Capture(format!("reg: {e}")))?;
                    let reg_cb = registry.clone();
                    let meta_holder: Rc<RefCell<Option<(MetadataListener, Metadata)>>> =
                        Rc::new(RefCell::new(None));
                    let meta_cb = Rc::clone(&meta_holder);
                    let value_rc: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
                    let value_cb = Rc::clone(&value_rc);
                    let has_vsink_rc = Rc::new(RefCell::new(false));
                    let has_vsink_cb = Rc::clone(&has_vsink_rc);

                    let _reg_listener = registry
                        .add_listener_local()
                        .global(move |global| {
                            if global.type_ == ObjectType::Node {
                                if let Some(nn) = global.props.and_then(|p| p.get("node.name")) {
                                    if nn == THROWBEAM_VIRTUAL_SINK_NAME
                                        || (nn.starts_with("throwbeam_") && nn.ends_with("_sink"))
                                    {
                                        *has_vsink_cb.borrow_mut() = true;
                                    }
                                }
                                return;
                            }
                            if global.type_ != ObjectType::Metadata {
                                return;
                            }
                            if global.props.and_then(|p| p.get("metadata.name")) != Some("default")
                            {
                                return;
                            }
                            if let Ok(meta) = reg_cb.bind::<Metadata, _>(global) {
                                let v = Rc::clone(&value_cb);
                                let hv = Rc::clone(&has_vsink_cb);
                                let l = meta
                                    .add_listener_local()
                                    .property(move |subject, key, _ty, val| {
                                        if subject == 0 {
                                            if key == Some("default.configured.audio.sink") {
                                                *v.borrow_mut() = val.map(String::from);
                                            }
                                            if matches!(
                                                key,
                                                Some(
                                                    "default.configured.audio.sink"
                                                        | "default.audio.sink"
                                                )
                                            ) && (DefaultSinkPolicy::is_ours(val)
                                                || val.is_some_and(|s| {
                                                    s.contains("throwbeam_") && s.contains("_sink")
                                                }))
                                            {
                                                *hv.borrow_mut() = true;
                                            }
                                        }
                                        0
                                    })
                                    .register();
                                *meta_cb.borrow_mut() = Some((l, meta));
                            }
                        })
                        .register();

                    let sync1 = core
                        .sync(0)
                        .map_err(|e| CoreError::Capture(format!("sync1: {e}")))?;
                    let sync2: Rc<RefCell<Option<pw::spa::utils::result::AsyncSeq>>> =
                        Rc::new(RefCell::new(None));
                    let sync2_cb = Rc::clone(&sync2);
                    let core_cb = core.clone();
                    let ml_weak = mainloop.downgrade();
                    let _cl = core
                        .add_listener_local()
                        .done(move |id, seq| {
                            if id != pw::core::PW_ID_CORE {
                                return;
                            }
                            if seq == sync1 {
                                if let Ok(s2) = core_cb.sync(0) {
                                    *sync2_cb.borrow_mut() = Some(s2);
                                } else if let Some(ml) = ml_weak.upgrade() {
                                    ml.quit();
                                }
                            } else if *sync2_cb.borrow() == Some(seq) {
                                if let Some(ml) = ml_weak.upgrade() {
                                    ml.quit();
                                }
                            }
                        })
                        .register();

                    mainloop.run();
                    *meta_holder.borrow_mut() = None;
                    drop(_cl);
                    drop(_reg_listener);
                    drop(registry);
                    let out = value_rc.borrow().clone();
                    let live_vsink = *has_vsink_rc.borrow();
                    Ok((out, live_vsink))
                })();
                let _ = tx.send(res);
            })
            .map_err(|e| CoreError::Capture(format!("spawn query: {e}")))?;

        let res = rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap_or_else(|_| Err(CoreError::Capture("query default sink timeout".to_string())));
        let _ = handle.join();
        res
    }

    #[test]
    fn test_default_sink_policy_handles_wireplumber_race_hotplug_override_and_fallback_restore() {
        let t0 = std::time::Instant::now();
        let mut policy = DefaultSinkPolicy::default();

        // Case 1: Initial metadata arrives; `default.configured.audio.sink` was unset, only
        // `default.audio.sink` = laptop speaker was present.
        let speaker = "{\"name\":\"alsa_output.pci.HiFi__Speaker__sink\"}";
        let vsink = format!("{{\"name\":\"{THROWBEAM_VIRTUAL_SINK_NAME}\"}}");
        policy.on_property("default.audio.sink", Some(speaker), t0);
        policy.metadata_synced = true;
        policy.arm_hotplug_guard(t0);

        // Before `sink_ready` (`virtual_sink_node_id` + monitor ports linked), must NOT write early!
        assert_eq!(
            policy.plan_reconcile(t0, false),
            SinkMetadataWrites {
                set_configured: None,
                set_active: None,
            }
        );

        // Once virtual sink + ports are ready, initial reconcile sets `default.configured.audio.sink`
        policy.sink_ready = true;
        assert_eq!(
            policy.plan_reconcile(t0 + Duration::from_millis(10), false),
            SinkMetadataWrites {
                set_configured: Some(Some(vsink.clone())),
                set_active: None,
            }
        );

        // Case 2: WirePlumber race in Extended Display (`Meta-0` creation) — `default.audio.sink`
        // stayed stuck on `speaker` 200 ms later. Periodic reconcile heals BOTH keys!
        assert_eq!(
            policy.plan_reconcile(t0 + Duration::from_millis(210), true),
            SinkMetadataWrites {
                set_configured: Some(Some(vsink.clone())),
                set_active: Some(vsink.clone()),
            }
        );

        // Case 3: Mutter monitor hotplug resets `default.configured.audio.sink` within guard window
        // (e.g. t0 + 600 ms when GNOME Shell reconfigures `Meta-0`) -> NOT treated as user override!
        policy.on_property(
            "default.configured.audio.sink",
            Some(speaker),
            t0 + Duration::from_millis(600),
        );
        assert!(!policy.user_overrode_sink);
        assert_eq!(
            policy.plan_reconcile(t0 + Duration::from_millis(650), true),
            SinkMetadataWrites {
                set_configured: Some(Some(vsink.clone())),
                set_active: None,
            }
        );

        // Case 4: Shutdown when `saved_original_configured` was unset (`None`) falls back cleanly
        // to `saved_original_active` (`speaker`) so `gsd-media-keys` never loses its default sink!
        assert_eq!(
            policy.plan_restore(),
            Some(SinkMetadataWrites {
                set_configured: Some(Some(speaker.to_string())),
                set_active: Some(speaker.to_string()),
            })
        );

        // Case 5: Manual user switch in GNOME Sound Settings AFTER hotplug guard expires is respected!
        let mut policy2 = DefaultSinkPolicy::default();
        policy2.on_property("default.configured.audio.sink", Some(speaker), t0);
        policy2.on_property("default.audio.sink", Some(speaker), t0);
        policy2.metadata_synced = true;
        policy2.sink_ready = true;
        policy2.arm_hotplug_guard(t0);
        let _ = policy2.plan_reconcile(t0, true);

        let headphones = "{\"name\":\"bluez_output.80_AF_19_1B_6B_A1.1\"}";
        let after_guard = t0 + VIRTUAL_SINK_HOTPLUG_GUARD + Duration::from_millis(100);
        policy2.on_property(
            "default.configured.audio.sink",
            Some(headphones),
            after_guard,
        );
        assert!(policy2.user_overrode_sink);
        assert_eq!(
            policy2.plan_reconcile(after_guard + Duration::from_millis(200), true),
            SinkMetadataWrites {
                set_configured: None,
                set_active: None,
            }
        );
        assert_eq!(policy2.plan_restore(), None);

        // Case 6: Stale legacy `throwbeam_*_sink` left in `default.configured.audio.sink` from an
        // upgraded/killed prior process MUST NOT poison `saved_original_configured`; reconcile
        // migrates to `throwbeam_virtual_sink` and restore falls back cleanly to `speaker`!
        let mut policy3 = DefaultSinkPolicy::default();
        let legacy_vsink = "{\"name\":\"throwbeam_legacy_sink\"}";
        policy3.on_property("default.configured.audio.sink", Some(legacy_vsink), t0);
        policy3.on_property("default.audio.sink", Some(speaker), t0);
        policy3.metadata_synced = true;
        policy3.sink_ready = true;
        policy3.arm_hotplug_guard(t0);
        assert_eq!(policy3.saved_original_configured, None);
        assert_eq!(
            policy3.plan_reconcile(t0 + Duration::from_millis(10), true),
            SinkMetadataWrites {
                set_configured: Some(Some(vsink.clone())),
                set_active: Some(vsink),
            }
        );
        assert_eq!(
            policy3.plan_restore(),
            Some(SinkMetadataWrites {
                set_configured: Some(Some(speaker.to_string())),
                set_active: Some(speaker.to_string()),
            })
        );
    }

    static DEFAULT_SINK_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_live_virtual_sink_default_routing_and_restore() {
        let _sink_lock = DEFAULT_SINK_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if list_audio_targets().is_err() {
            eprintln!("[skip] live PipeWire virtual sink test skipped (daemon unavailable)");
            return;
        }

        let (orig_default, live_cast_owns_vsink) =
            query_default_configured_sink().expect("query original default sink");
        let clock = Arc::new(MonotonicClockBase::now());
        let ring = Arc::new(ZeroCopyRingBuffer::<AudioFrame, 64>::new());
        let notify = Arc::new(tokio::sync::Notify::new());

        if live_cast_owns_vsink {
            // An active ThrowBeam session already owns `throwbeam_virtual_sink` on this host:
            // isolate the test onto a PID-scoped virtual sink with `manage_default_sink = false`
            // and `target.object` + `node.dont-move = true` so the user's live cast is untouched!
            let test_sink_name = format!("throwbeam_test_vsink_{}", std::process::id());
            let mut capture = PipeWireAudioCapture::start_internal(
                AudioIsolationTarget::SystemMix {
                    mute_local_speakers: true,
                },
                Some("ThrowBeam (Isolated Test Sink)".to_string()),
                test_sink_name.clone(),
                false,
                AUDIO_SAMPLE_RATE_48K,
                Arc::clone(&clock),
                Arc::clone(&ring),
                Arc::clone(&notify),
                None,
                None,
            )
            .expect("start isolated virtual sink capture");

            capture.reassert_virtual_sink();

            let sim_app = format!("ThrowBeam-Isolated-Browser-{}", std::process::id());
            let (q_sim, h_sim) =
                spawn_sim_browser_playback_stream_targeted(&sim_app, Some(&test_sink_name))
                    .expect("spawn isolated targeted playback stream");

            let _ = ring.drain_all();
            let mut frames = 0u64;
            let mut max_peak = 0u32;
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < deadline && (frames < 15 || max_peak == 0) {
                while ring.try_pop().is_some() {
                    frames += 1;
                }
                max_peak = max_peak.max(capture.peak_level_permille());
                thread::sleep(Duration::from_millis(20));
            }

            assert!(
                capture.virtual_sink_node_id().is_some(),
                "isolated virtual sink must publish a valid PipeWire node_id"
            );
            assert!(
                capture.active_link_count() >= 2,
                "isolated virtual sink capture must link monitor_FL/FR (>= 2 links), got {}",
                capture.active_link_count()
            );
            assert!(
                frames >= 10,
                "isolated virtual sink must deliver captured frames, got {frames}"
            );
            assert!(
                max_peak > 50,
                "isolated virtual sink monitor must capture non-zero PCM peak, got {max_peak}"
            );

            let _ = q_sim.send(());
            let _ = h_sim.join();
            capture.stop();
            assert_eq!(capture.virtual_sink_node_id(), None);

            let (after_default, _) =
                query_default_configured_sink().expect("query default sink after isolated test");
            assert_eq!(
                after_default, orig_default,
                "isolated virtual sink test must never mutate live session default.configured.audio.sink"
            );
            return;
        }

        // Start a pre-existing browser playback stream BEFORE ThrowBeam starts (matching real user
        // sessions where Brave/Spotify is already open when entering Extend Display!)
        let pre_app = format!("ThrowBeam-PreExisting-Browser-{}", std::process::id());
        let (q_pre, h_pre) = spawn_sim_browser_playback_stream_default_routed(&pre_app)
            .expect("spawn pre-existing browser");
        thread::sleep(Duration::from_millis(80));

        let mut capture = PipeWireAudioCapture::start_with_options(
            AudioIsolationTarget::SystemMix {
                mute_local_speakers: true,
            },
            Some("ThrowBeam (Test Virtual Sink)".to_string()),
            Arc::clone(&clock),
            Arc::clone(&ring),
            Arc::clone(&notify),
            None,
            None,
        )
        .expect("start virtual sink capture");

        // Exercise `reassert_virtual_sink()` (called during Extend Display / Mirror hot-swaps)
        capture.reassert_virtual_sink();

        // Wait for default sink switch to take effect in PipeWire metadata
        let switch_deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut switched_ok = false;
        while std::time::Instant::now() < switch_deadline {
            if let Ok((Some(cur), _)) = query_default_configured_sink() {
                if cur.contains(THROWBEAM_VIRTUAL_SINK_NAME) {
                    switched_ok = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(30));
        }
        assert!(
            switched_ok,
            "PipeWire default.configured.audio.sink must switch to {THROWBEAM_VIRTUAL_SINK_NAME}"
        );

        // Verify the pre-existing browser stream automatically migrated into `throwbeam_virtual_sink`!
        let _ = ring.drain_all();
        let mut frames = 0u64;
        let mut max_peak = 0u32;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline && (frames < 15 || max_peak == 0) {
            while ring.try_pop().is_some() {
                frames += 1;
            }
            max_peak = max_peak.max(capture.peak_level_permille());
            thread::sleep(Duration::from_millis(20));
        }

        assert!(
            capture.virtual_sink_node_id().is_some(),
            "virtual sink must publish a valid PipeWire node_id"
        );
        assert!(
            capture.active_link_count() >= 2,
            "virtual sink capture must link monitor_FL/FR (>= 2 links), got {}",
            capture.active_link_count()
        );
        assert!(
            frames >= 10,
            "virtual sink must deliver captured frames, got {frames}"
        );
        assert!(
            max_peak > 50,
            "virtual sink monitor must capture non-zero PCM peak from migrated pre-existing browser stream, got {max_peak}"
        );

        let _ = q_pre.send(());
        let _ = h_pre.join();

        // Stop capture -> must restore original default sink cleanly!
        capture.stop();
        assert_eq!(capture.virtual_sink_node_id(), None);
        thread::sleep(Duration::from_millis(100));
        let (after_default, _) =
            query_default_configured_sink().expect("query restored default sink");
        if orig_default.is_some() {
            assert_eq!(
                after_default, orig_default,
                "stopping virtual sink capture must restore original default.configured.audio.sink"
            );
        }
    }

    #[test]
    fn test_dynamic_linker_publishes_and_clears_virtual_sink_node_id_deterministically() {
        let published = Arc::new(AtomicU32::new(pw::constants::ID_ANY));
        let active_links = Arc::new(AtomicUsize::new(0));
        let mut linker = DynamicLinkerState::new(
            AppAudioMatcher::from_target(&AudioIsolationTarget::SystemMix {
                mute_local_speakers: true,
            }),
            "throwbeam-audio-capture-test".to_string(),
            Some(THROWBEAM_VIRTUAL_SINK_NAME.to_string()),
            Arc::clone(&published),
            active_links,
            None,
        );

        assert_eq!(published.load(Ordering::Acquire), pw::constants::ID_ANY);
        assert!(!linker.on_virtual_sink_global(42, Some("alsa_output.pci-0000_00_1f.3")));
        assert_eq!(published.load(Ordering::Acquire), pw::constants::ID_ANY);

        // Matching virtual sink global publishes exact PipeWire node.id
        assert!(linker.on_virtual_sink_global(84, Some(THROWBEAM_VIRTUAL_SINK_NAME)));
        assert_eq!(linker.virtual_sink_node_id, Some(84));
        assert_eq!(published.load(Ordering::Acquire), 84);
        assert!(linker.matched_nodes.contains_key(&84));

        // Removing an unrelated global preserves node_id = 84
        linker.on_global_remove(42);
        assert_eq!(published.load(Ordering::Acquire), 84);

        // Removing the virtual sink global resets published node_id back to ID_ANY
        linker.on_global_remove(84);
        assert_eq!(linker.virtual_sink_node_id, None);
        assert_eq!(published.load(Ordering::Acquire), pw::constants::ID_ANY);
        assert!(!linker.matched_nodes.contains_key(&84));
    }

    #[test]
    fn test_capture_stream_properties_explicitly_disable_node_autoconnect() {
        for (use_virtual_sink, rate) in [(true, 48_000u32), (false, 48_000u32), (true, 44_100u32)] {
            let latency = capture_node_latency_for_rate(rate);
            let props = build_capture_stream_properties(
                "throwbeam-audio-capture-test-99",
                latency,
                use_virtual_sink,
            );
            assert_eq!(
                props.get("node.autoconnect"),
                Some("false"),
                "ThrowBeam Audio capture stream must set node.autoconnect=false (use_virtual_sink={use_virtual_sink})"
            );
            assert_eq!(props.get("node.dont-reconnect"), Some("true"));
            assert_eq!(props.get("node.description"), Some("ThrowBeam Audio"));
            assert_eq!(props.get("stream.capture.sink"), None);
            if use_virtual_sink {
                assert_eq!(props.get("node.passive"), None);
            } else {
                assert_eq!(props.get("node.passive"), Some("true"));
            }
        }
    }

    #[test]
    fn test_audio_quantum_accumulator_drift_free_pts_at_44k1_and_48k() {
        for sample_rate in [AUDIO_SAMPLE_RATE_48K, AUDIO_SAMPLE_RATE] {
            let mut acc = AudioQuantumAccumulator::with_sample_rate(sample_rate);
            assert_eq!(acc.sample_rate(), sample_rate);
            let frame_dur = acc.frame_duration_ns();
            assert_eq!(frame_dur, audio_frame_duration_ns(sample_rate));

            // Simulate 100,000 emitted ALAC frames fed as 1024-sample (4096 B) PipeWire quanta
            // with +/- 3 ms callback jitter.
            let anchor = 1_000_000_000u64;
            let quantum_bytes = vec![0x2Au8; 4096];
            let nominal_cb_ns = exact_samples_duration_ns(1024, sample_rate);

            let mut emitted_count = 0u64;
            let mut prev_pts: Option<u64> = None;
            let mut last_pts = 0u64;
            let mut cb_idx = 0u64;

            while emitted_count < 100_000 {
                // Inject alternating callback jitter (including slight negative jitter)
                let jitter: i64 = if cb_idx.is_multiple_of(2) {
                    2_500_000
                } else {
                    -2_500_000
                };
                let wall_ns = (anchor + cb_idx * nominal_cb_ns).saturating_add_signed(jitter);
                acc.push_bytes(&quantum_bytes, wall_ns, |f| {
                    assert_eq!(f.sequence, emitted_count);
                    assert_eq!(f.sample_rate, sample_rate);
                    assert_eq!(f.channels, ALAC_CHANNELS);
                    assert_eq!(f.samples_per_channel, ALAC_FRAME_SAMPLES);
                    assert_eq!(f.payload.len(), RAW_PCM_FRAME_BYTES);
                    assert_eq!(f.format, AudioFormat::PcmS16Le);
                    if let Some(prev) = prev_pts {
                        let delta = f.pts_ns.checked_sub(prev).expect("strictly monotonic pts");
                        assert!(
                            delta == frame_dur || delta == frame_dur + 1,
                            "frame delta must stay on exact rational grid at {sample_rate} Hz (got {delta})"
                        );
                    }
                    prev_pts = Some(f.pts_ns);
                    last_pts = f.pts_ns;
                    emitted_count += 1;
                });
                cb_idx += 1;
            }

            // First callback anchored at `anchor + 2_500_000`; after 100,000 frames (>12 min),
            // rational sample clock must have ZERO cumulative rounding drift!
            let first_anchor = anchor + 2_500_000;
            let expected_last_pts = first_anchor
                + exact_samples_duration_ns(
                    (emitted_count - 1) * u64::from(ALAC_FRAME_SAMPLES),
                    sample_rate,
                );
            assert_eq!(
                last_pts, expected_last_pts,
                "zero cumulative PTS drift required over {emitted_count} frames at {sample_rate} Hz"
            );
            assert_eq!(acc.sequence(), emitted_count);
            assert_eq!(acc.last_emitted_pts_ns(), Some(last_pts));
        }
    }

    #[test]
    fn test_audio_quantum_accumulator_monotonic_pts_across_pause_resume_and_silence_padding() {
        // Subcase A: Live -> partial tail -> silence padding -> resumed live (seamless grid)
        let mut acc = AudioQuantumAccumulator::with_sample_rate(AUDIO_SAMPLE_RATE_48K);
        let mut frames = Vec::new();

        // Push 2000 bytes (1 full 1408 B frame + 592 B partial remainder)
        let pcm1 = vec![0x55u8; 2000];
        acc.push_bytes(&pcm1, 10_000_000, |f| frames.push(f));
        assert_eq!(frames.len(), 1);
        assert_eq!(acc.buffered_bytes(), 592);
        assert_eq!(frames[0].pts_ns, 10_000_000);

        // Pause for 120 ms (<= 150 ms reanchor window), emit 5 paced silence frames
        for i in 0..5u64 {
            let t = 130_000_000 + i * 7_333_333;
            acc.emit_silence_frame(t, |f| frames.push(f));
        }
        assert_eq!(acc.buffered_bytes(), 0);
        assert_eq!(frames.len(), 6);
        // Frame 1 must preserve the 592 trailing PCM bytes and zero-pad the rest
        assert!(frames[1].payload[..592].iter().all(|&b| b == 0x55));
        assert!(frames[1].payload[592..].iter().all(|&b| b == 0));
        // Frames 2..6 must be pure zero silence
        for sf in &frames[2..6] {
            assert!(sf.payload.iter().all(|&b| b == 0));
        }

        // Resume live audio right after silence
        let pcm2 = vec![0x77u8; RAW_PCM_FRAME_BYTES * 2];
        acc.push_bytes(&pcm2, 167_000_000, |f| frames.push(f));
        assert_eq!(frames.len(), 8);
        assert!(frames[6].payload.iter().all(|&b| b == 0x77));
        assert!(frames[7].payload.iter().all(|&b| b == 0x77));

        for (i, f) in frames.iter().enumerate() {
            assert_eq!(f.sequence, i as u64);
            if i > 0 {
                let d = f
                    .pts_ns
                    .checked_sub(frames[i - 1].pts_ns)
                    .expect("monotonic");
                assert!(d == 7_333_333 || d == 7_333_334, "seamless delta got {d}");
            }
        }

        // Subcase B: Unpadded 5-second pause re-anchors forward cleanly without losing bytes
        let mut acc_gap = AudioQuantumAccumulator::with_sample_rate(AUDIO_SAMPLE_RATE_48K);
        let mut gap_frames = Vec::new();
        acc_gap.push_bytes(&vec![0x11u8; RAW_PCM_FRAME_BYTES * 3], 100_000_000, |f| {
            gap_frames.push(f);
        });
        assert_eq!(gap_frames.len(), 3);
        assert_eq!(gap_frames[2].pts_ns, 114_666_666);

        // 5-second pause, then resume starting with a sub-quantum 400 B chunk + 1008 B chunk
        acc_gap.push_bytes(&vec![0x22u8; 400], 5_100_000_000, |f| gap_frames.push(f));
        assert_eq!(gap_frames.len(), 3);
        acc_gap.push_bytes(
            &vec![0x33u8; 1008 + RAW_PCM_FRAME_BYTES],
            5_105_000_000,
            |f| {
                gap_frames.push(f);
            },
        );
        assert_eq!(gap_frames.len(), 5);
        assert_eq!(gap_frames[3].sequence, 3);
        assert_eq!(gap_frames[3].pts_ns, 5_100_000_000);
        assert_eq!(gap_frames[4].sequence, 4);
        assert_eq!(gap_frames[4].pts_ns, 5_107_333_333);
        assert!(gap_frames[3].payload[..400].iter().all(|&b| b == 0x22));
        assert!(gap_frames[3].payload[400..].iter().all(|&b| b == 0x33));

        // Subcase C: Back-to-back PipeWire bursts with identical / regressed timestamps never regress PTS
        let mut acc_burst = AudioQuantumAccumulator::with_sample_rate(AUDIO_SAMPLE_RATE_48K);
        let mut burst_frames = Vec::new();
        acc_burst.push_bytes(&vec![0xAAu8; 4096], 50_000_000, |f| burst_frames.push(f));
        acc_burst.push_bytes(&vec![0xBBu8; 4096], 50_000_000, |f| burst_frames.push(f));
        acc_burst.push_bytes(&vec![0xCCu8; 4096], 45_000_000, |f| burst_frames.push(f));
        assert!(burst_frames.len() >= 8);
        for pair in burst_frames.windows(2) {
            assert!(
                pair[1].pts_ns > pair[0].pts_ns,
                "back-to-back burst must never regress pts_ns ({} -> {})",
                pair[0].pts_ns,
                pair[1].pts_ns
            );
        }
    }

    #[test]
    fn test_audio_quantum_accumulator_bounded_pts_lag_across_ten_pause_silence_resume_cycles() {
        for sample_rate in [AUDIO_SAMPLE_RATE_48K, AUDIO_SAMPLE_RATE] {
            let mut acc = AudioQuantumAccumulator::with_sample_rate(sample_rate);
            let mut pacer =
                AudioSilencePacer::new(sample_rate, 0, SilencePacingConfig::standalone_default());
            let cb_interval_ns = exact_samples_duration_ns(1024, sample_rate);
            let tick_ns = SILENCE_PACER_TICK_INTERVAL.as_nanos() as u64;
            let live_chunk = vec![0x3Cu8; 1024 * 4]; // 1024 stereo S16LE samples

            let mut now_ns = 100_000_000u64;
            let mut prev_seq: Option<u64> = None;
            let mut prev_pts: Option<u64> = None;
            let mut max_observed_lag_ns = 0u64;
            let mut total_live_frames = 0u64;
            let mut total_silence_frames = 0u64;

            for _cycle in 0..10 {
                // Active playback phase (~210 ms of 1024-sample PipeWire callbacks)
                for _ in 0..10 {
                    pacer.on_pcm_received(now_ns);
                    acc.push_bytes(&live_chunk, now_ns, |f| {
                        if let Some(ps) = prev_seq {
                            assert_eq!(f.sequence, ps + 1, "sequence must remain contiguous");
                        }
                        if let Some(pp) = prev_pts {
                            assert!(
                                f.pts_ns > pp,
                                "pts_ns must stay strictly monotonic ({pp} -> {})",
                                f.pts_ns
                            );
                        }
                        let lag = now_ns.saturating_sub(f.pts_ns);
                        assert!(
                            lag <= AUDIO_PTS_GAP_REANCHOR_NS,
                            "live PTS lag {lag} ns exceeded reanchor bound {} ns at {sample_rate} Hz",
                            AUDIO_PTS_GAP_REANCHOR_NS
                        );
                        max_observed_lag_ns = max_observed_lag_ns.max(lag);
                        prev_seq = Some(f.sequence);
                        prev_pts = Some(f.pts_ns);
                        total_live_frames += 1;
                    });
                    now_ns += cb_interval_ns;
                }

                // Pause phase (400 ms) with linked silence pacing (120 ms idle threshold <= 150 ms
                // reanchor window, then 10 ms ticks at 1x rate). Without cumulative lag re-anchoring,
                // 10 cycles accumulate >1.1 s of permanent PTS lag behind `now_ns`.
                for _ in 0..40 {
                    now_ns += tick_ns;
                    let due = pacer.frames_due(now_ns, true, false);
                    for _ in 0..due {
                        acc.emit_silence_frame(now_ns, |f| {
                            if let Some(ps) = prev_seq {
                                assert_eq!(f.sequence, ps + 1, "sequence must remain contiguous");
                            }
                            if let Some(pp) = prev_pts {
                                assert!(
                                    f.pts_ns > pp,
                                    "pts_ns must stay strictly monotonic ({pp} -> {})",
                                    f.pts_ns
                                );
                            }
                            let lag = now_ns.saturating_sub(f.pts_ns);
                            assert!(
                                lag <= AUDIO_PTS_GAP_REANCHOR_NS,
                                "silence PTS lag {lag} ns exceeded reanchor bound {} ns at {sample_rate} Hz",
                                AUDIO_PTS_GAP_REANCHOR_NS
                            );
                            max_observed_lag_ns = max_observed_lag_ns.max(lag);
                            prev_seq = Some(f.sequence);
                            prev_pts = Some(f.pts_ns);
                            total_silence_frames += 1;
                        });
                    }
                }
            }

            assert!(total_live_frames >= 250);
            assert!(total_silence_frames >= 250);
            let final_pts = prev_pts.expect("at least one frame emitted");
            let final_lag = now_ns.saturating_sub(final_pts);
            assert!(
                final_lag <= AUDIO_PTS_GAP_REANCHOR_NS,
                "final PTS lag after 10 pause/silence/resume cycles at {sample_rate} Hz must stay bounded (got {final_lag} ns)"
            );
            assert!(
                max_observed_lag_ns <= AUDIO_PTS_GAP_REANCHOR_NS,
                "max PTS lag across 10 cycles must stay <= {} ns (got {max_observed_lag_ns} ns)",
                AUDIO_PTS_GAP_REANCHOR_NS
            );
        }
    }

    #[test]
    fn test_audio_silence_pacer_thresholds_rational_rate_resume_and_stall_clamping() {
        // 1. Disabled pacer emits nothing
        let mut disabled =
            AudioSilencePacer::new(AUDIO_SAMPLE_RATE_48K, 0, SilencePacingConfig::disabled());
        assert!(!disabled.is_enabled());
        assert_eq!(disabled.frames_due(1_000_000_000, false, false), 0);

        // 2. Active PCM at 1024/2048/4096-sample intervals (up to ~93 ms) never triggers false silence
        let mut pacer = AudioSilencePacer::new(
            AUDIO_SAMPLE_RATE,
            0,
            SilencePacingConfig::standalone_default(),
        );
        let mut now_ns = 0u64;
        for _ in 0..20 {
            pacer.on_pcm_received(now_ns);
            // 4096 samples @ 44.1 kHz = 92.88 ms (< 120 ms linked threshold)
            now_ns += 92_880_000;
            assert_eq!(pacer.frames_due(now_ns, true, false), 0);
            assert!(!pacer.is_in_silence_mode());
        }

        // 3. Idle threshold boundaries: unlinked (40 ms), linked (120 ms), virtual sink (250 ms)
        let mut p_thresh = AudioSilencePacer::new(
            AUDIO_SAMPLE_RATE_48K,
            1_000_000_000,
            SilencePacingConfig::standalone_default(),
        );
        assert_eq!(p_thresh.frames_due(1_039_999_999, false, false), 0);
        assert_eq!(p_thresh.frames_due(1_040_000_000, false, false), 1);
        assert!(p_thresh.is_in_silence_mode());

        // Real PCM immediately disengages silence mode
        p_thresh.on_pcm_received(1_050_000_000);
        assert!(!p_thresh.is_in_silence_mode());
        assert_eq!(p_thresh.frames_due(1_169_999_999, true, false), 0);
        assert_eq!(p_thresh.frames_due(1_170_000_000, true, false), 1);

        // Virtual sink emergency guard waits 250 ms
        p_thresh.on_pcm_received(2_000_000_000);
        assert_eq!(p_thresh.frames_due(2_249_999_999, true, true), 0);
        assert_eq!(p_thresh.frames_due(2_250_000_000, true, true), 1);

        // 4. Drift-free rational silence pacing over 60 simulated seconds at 48 kHz & 44.1 kHz
        for sr in [AUDIO_SAMPLE_RATE_48K, AUDIO_SAMPLE_RATE] {
            let mut p = AudioSilencePacer::new(sr, 0, SilencePacingConfig::standalone_default());
            let mut total = 0u64;
            // Start ticking at 40 ms (initial entry) and tick every 10 ms for 60.00 seconds
            let start_idle = 40_000_000u64;
            let mut t = start_idle;
            for _ in 0..=6_000 {
                total += p.frames_due(t, false, false) as u64;
                t += 10_000_000;
            }
            let expected = 1 + (60u64 * u64::from(sr)) / u64::from(ALAC_FRAME_SAMPLES);
            assert!(
                total.abs_diff(expected) <= 1,
                "60s silence pacing at {sr} Hz must be drift-free (expected {expected}, got {total})"
            );
            assert_eq!(p.total_silence_frames(), total);
        }

        // 5. Severe OS suspend/stall (60 s jump) clamps cleanly to 1 frame instead of flooding
        let mut p_stall = AudioSilencePacer::new(
            AUDIO_SAMPLE_RATE_48K,
            0,
            SilencePacingConfig::standalone_default(),
        );
        assert_eq!(p_stall.frames_due(50_000_000, false, false), 1);
        assert_eq!(p_stall.frames_due(60_050_000_000, false, false), 1);
    }

    #[test]
    fn test_standalone_audio_capture_config_builders_and_sample_rate_normalization() {
        assert_eq!(normalize_audio_sample_rate(48_000), 48_000);
        assert_eq!(normalize_audio_sample_rate(44_100), 44_100);
        assert_eq!(normalize_audio_sample_rate(0), 44_100);
        assert_eq!(normalize_audio_sample_rate(96_000), 44_100);

        let def = StandaloneAudioCaptureConfig::default();
        assert_eq!(def.source, AudioCaptureSource::DefaultSinkMonitor);
        assert_eq!(def.sample_rate, AUDIO_SAMPLE_RATE_48K);
        assert!(def.silence_pacing.enabled);
        assert!(!def.uses_virtual_sink());
        assert!(!def.manage_default_sink);

        let homepod = StandaloneAudioCaptureConfig::virtual_sink(None)
            .with_virtual_sink_description("ThrowBeam (HomePod)")
            .with_alac_44k1();
        assert_eq!(
            homepod.source,
            AudioCaptureSource::VirtualSink {
                description: Some("ThrowBeam (HomePod)".to_string()),
            }
        );
        assert_eq!(homepod.sample_rate, AUDIO_SAMPLE_RATE);
        assert!(homepod.uses_virtual_sink());
        assert!(homepod.manage_default_sink);
        assert!(homepod.silence_pacing.enabled);

        let custom = StandaloneAudioCaptureConfig::pre_mute_system_mix()
            .with_sample_rate(96_000)
            .with_alac_48k()
            .without_silence_pacing()
            .with_virtual_sink_name("custom_sink")
            .with_manage_default_sink(false);
        assert_eq!(custom.source, AudioCaptureSource::PreMuteSystemMix);
        assert_eq!(custom.sample_rate, AUDIO_SAMPLE_RATE_48K);
        assert!(!custom.silence_pacing.enabled);
        assert_eq!(custom.virtual_sink_name, "custom_sink");

        let isolated = StandaloneAudioCaptureConfig::for_target(
            AudioIsolationTarget::ApplicationProcess {
                pid: 42,
                binary_name: Some("spotify".to_string()),
            },
            None,
        );
        assert!(matches!(
            isolated.source,
            AudioCaptureSource::IsolatedTarget(AudioIsolationTarget::ApplicationProcess {
                pid: 42,
                ..
            })
        ));
        assert!(!isolated.manage_default_sink);
        assert!(isolated.silence_pacing.enabled);
    }

    #[test]
    fn test_parse_pipewire_default_sink_name_and_default_sink_monitor_tracker() {
        assert_eq!(
            parse_pipewire_default_sink_name(Some(
                "{\"name\":\"alsa_output.pci-0000_00_1f.3.analog-stereo\"}"
            )),
            Some("alsa_output.pci-0000_00_1f.3.analog-stereo".to_string())
        );
        assert_eq!(
            parse_pipewire_default_sink_name(Some(
                "{ \"priority\": 100, \"name\" : \"easyeffects_sink\" }"
            )),
            Some("easyeffects_sink".to_string())
        );
        assert_eq!(
            parse_pipewire_default_sink_name(Some("{\"name\":\"usb\\\\dac\\\"1\"}")),
            Some("usb\\dac\"1".to_string())
        );
        assert_eq!(
            parse_pipewire_default_sink_name(Some("plain_sink_name")),
            Some("plain_sink_name".to_string())
        );
        assert_eq!(
            parse_pipewire_default_sink_name(Some("{\"name\":\"\"}")),
            None
        );
        assert_eq!(parse_pipewire_default_sink_name(Some("{}")), None);
        assert_eq!(parse_pipewire_default_sink_name(Some("   ")), None);
        assert_eq!(parse_pipewire_default_sink_name(None), None);

        let mut tracker = DefaultSinkMonitorTracker::default();
        tracker.on_sink_added(10, "alsa_output.speaker".to_string(), 1000, false);
        tracker.on_sink_added(20, "bluez_output.headphones".to_string(), 1500, false);
        tracker.on_sink_added(30, THROWBEAM_VIRTUAL_SINK_NAME.to_string(), 5000, false);

        // Before metadata sync and without default properties, wait instead of guessing
        assert_eq!(tracker.resolved_sink_node_id(), None);

        // After metadata sync with no explicit default, choose highest-priority non-ThrowBeam sink
        tracker.mark_metadata_synced();
        assert_eq!(tracker.resolved_sink_node_id(), Some(20));

        // Explicit `default.configured.audio.sink` overrides fallback
        tracker.on_default_configured_property(Some("{\"name\":\"alsa_output.speaker\"}"));
        assert_eq!(tracker.resolved_sink_node_id(), Some(10));

        // Explicit `default.audio.sink` overrides `default.configured.audio.sink`
        tracker.on_default_active_property(Some("{\"name\":\"bluez_output.headphones\"}"));
        assert_eq!(tracker.resolved_sink_node_id(), Some(20));

        // Removing active Bluetooth headphones falls back cleanly to configured speaker sink
        assert!(tracker.on_node_removed(20));
        assert_eq!(tracker.resolved_sink_node_id(), Some(10));
    }

    #[test]
    fn test_dynamic_linker_default_sink_monitor_duplex_mic_exclusion_and_aux_channel_fallback() {
        let published_vsink = Arc::new(AtomicU32::new(pw::constants::ID_ANY));
        let published_mon = Arc::new(AtomicU32::new(pw::constants::ID_ANY));
        let active_links = Arc::new(AtomicUsize::new(0));

        let mut linker = DynamicLinkerState::new_with_mode(
            LinkerMode::DefaultSinkMonitor,
            AppAudioMatcher::from_target(&AudioIsolationTarget::SystemMix {
                mute_local_speakers: false,
            }),
            "throwbeam-audio-capture-mon".to_string(),
            None,
            published_vsink,
            Arc::clone(&published_mon),
            active_links,
            None,
            None,
        );
        linker.our_node_id = Some(999);
        linker.ports.insert(
            9001,
            TrackedPort {
                port_id: 9001,
                node_id: 999,
                is_output: false,
                is_monitor: false,
                channel: AudioChannelKind::Fl,
                aux_index: None,
            },
        );
        linker.ports.insert(
            9002,
            TrackedPort {
                port_id: 9002,
                node_id: 999,
                is_output: false,
                is_monitor: false,
                channel: AudioChannelKind::Fr,
                aux_index: None,
            },
        );

        // Node 50: USB Audio/Duplex headset with BOTH mic capture ports (is_monitor=false)
        // AND sink monitor ports (is_monitor=true). Mic ports MUST NEVER be linked!
        linker.default_sink_tracker.on_sink_added(
            50,
            "alsa_duplex.headset".to_string(),
            1000,
            true,
        );
        linker.ports.insert(
            5001,
            TrackedPort {
                port_id: 5001,
                node_id: 50,
                is_output: true,
                is_monitor: false, // microphone capture_FL!
                channel: AudioChannelKind::Fl,
                aux_index: None,
            },
        );
        linker.ports.insert(
            5002,
            TrackedPort {
                port_id: 5002,
                node_id: 50,
                is_output: true,
                is_monitor: false, // microphone capture_FR!
                channel: AudioChannelKind::Fr,
                aux_index: None,
            },
        );
        linker.ports.insert(
            5011,
            TrackedPort {
                port_id: 5011,
                node_id: 50,
                is_output: true,
                is_monitor: true,
                channel: AudioChannelKind::Fl,
                aux_index: None,
            },
        );
        linker.ports.insert(
            5012,
            TrackedPort {
                port_id: 5012,
                node_id: 50,
                is_output: true,
                is_monitor: true,
                channel: AudioChannelKind::Fr,
                aux_index: None,
            },
        );

        // Node 60: Pro-audio USB DAC exposing only monitor_AUX0 / monitor_AUX1
        linker.default_sink_tracker.on_sink_added(
            60,
            "alsa_output.pro_dac".to_string(),
            900,
            false,
        );
        linker.ports.insert(
            6012,
            TrackedPort {
                port_id: 6012,
                node_id: 60,
                is_output: true,
                is_monitor: true,
                channel: classify_port_channel(Some("AUX1"), Some("monitor_AUX1")),
                aux_index: parse_aux_channel_index(Some("AUX1"), Some("monitor_AUX1")),
            },
        );
        linker.ports.insert(
            6011,
            TrackedPort {
                port_id: 6011,
                node_id: 60,
                is_output: true,
                is_monitor: true,
                channel: classify_port_channel(Some("AUX0"), Some("monitor_AUX0")),
                aux_index: parse_aux_channel_index(Some("AUX0"), Some("monitor_AUX0")),
            },
        );

        // Select Duplex headset -> links ONLY monitor_FL (5011) and monitor_FR (5012)
        linker
            .default_sink_tracker
            .on_default_active_property(Some("{\"name\":\"alsa_duplex.headset\"}"));
        assert!(linker.sync_monitored_sink_selection());
        assert_eq!(published_mon.load(Ordering::Acquire), 50);
        let mut desired = linker.compute_desired_links();
        desired.sort();
        assert_eq!(desired, vec![(50, 5011, 9001), (50, 5012, 9002)]);

        // Switch default output to Pro DAC -> links AUX0 (6011) -> FL and AUX1 (6012) -> FR
        linker
            .default_sink_tracker
            .on_default_active_property(Some("{\"name\":\"alsa_output.pro_dac\"}"));
        assert!(linker.sync_monitored_sink_selection());
        assert_eq!(published_mon.load(Ordering::Acquire), 60);
        let desired_dac = linker.compute_desired_links();
        assert_eq!(desired_dac, vec![(60, 6011, 9001), (60, 6012, 9002)]);
    }

    #[test]
    fn test_live_standalone_audio_only_silence_pacing_pause_resume_and_clean_teardown() {
        let _sink_lock = DEFAULT_SINK_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if list_audio_targets().is_err() {
            eprintln!(
                "[skip] live standalone audio-only silence/resume test skipped (daemon unavailable)"
            );
            return;
        }

        let sim_app = format!("ThrowBeam-Standalone-Audio-{}", std::process::id());
        let cfg = StandaloneAudioCaptureConfig::for_target(
            AudioIsolationTarget::ApplicationProcess {
                pid: 0,
                binary_name: Some(sim_app.to_ascii_lowercase()),
            },
            None,
        )
        .with_alac_48k();

        let mut capture =
            PipeWireAudioCapture::start_audio_only(cfg).expect("start standalone audio-only");
        assert!(capture.is_running());
        assert_eq!(capture.sample_rate(), AUDIO_SAMPLE_RATE_48K);
        assert!(capture.uses_silence_pacing());
        assert!(!capture.uses_virtual_sink());

        let mut last_seq: Option<u64> = None;
        let mut last_pts: Option<u64> = None;
        let mut verify_frame = |f: AudioFrame| {
            assert_eq!(f.sample_rate, AUDIO_SAMPLE_RATE_48K);
            assert_eq!(f.channels, ALAC_CHANNELS);
            assert_eq!(f.samples_per_channel, ALAC_FRAME_SAMPLES);
            assert_eq!(f.payload.len(), RAW_PCM_FRAME_BYTES);
            assert_eq!(f.format, AudioFormat::PcmS16Le);
            if let Some(ps) = last_seq {
                assert_eq!(f.sequence, ps + 1, "frame sequence must be contiguous");
            }
            if let Some(pp) = last_pts {
                assert!(
                    f.pts_ns > pp,
                    "pts_ns must be strictly monotonic ({pp} -> {})",
                    f.pts_ns
                );
            }
            last_seq = Some(f.sequence);
            last_pts = Some(f.pts_ns);
        };

        // Phase 1 (Initial idle): silence pacer prevents starvation with zero active streams
        let mut idle_frames = 0u64;
        let d1 = std::time::Instant::now() + Duration::from_millis(450);
        while std::time::Instant::now() < d1 && idle_frames < 8 {
            while let Some(f) = capture.audio_ring().try_pop() {
                assert!(
                    f.payload.iter().all(|&b| b == 0),
                    "idle silence frame must be zero PCM"
                );
                verify_frame(f);
                idle_frames += 1;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            idle_frames >= 5,
            "standalone audio-only must emit paced silence when idle, got {idle_frames}"
        );
        assert!(capture.silence_frames_emitted() >= 5);
        assert_eq!(capture.peak_level_permille(), 0);

        // Phase 2 (Playback starts): dynamic link + live PCM with seamless monotonic PTS
        let (q1, h1) = spawn_sim_browser_playback_stream(&sim_app).expect("spawn stream #1");
        let mut live1_frames = 0u64;
        let mut max_peak1 = 0u32;
        let d2 = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < d2 && (live1_frames < 15 || max_peak1 <= 50) {
            while let Some(f) = capture.audio_ring().try_pop() {
                verify_frame(f);
                live1_frames += 1;
            }
            max_peak1 = max_peak1.max(capture.peak_level_permille());
            thread::sleep(Duration::from_millis(15));
        }
        assert!(capture.active_link_count() >= 2);
        assert!(
            max_peak1 > 50,
            "expected live PCM peak > 50, got {max_peak1}"
        );

        // Phase 3 (Pause): stream stops -> links prune, peak resets, silence resumes seamlessly
        let _ = q1.send(());
        let _ = h1.join();
        let prune_dl = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < prune_dl && capture.active_link_count() > 0 {
            while let Some(f) = capture.audio_ring().try_pop() {
                verify_frame(f);
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(capture.active_link_count(), 0);

        let sil_before = capture.silence_frames_emitted();
        let d3 = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < d3
            && capture.silence_frames_emitted() < sil_before.saturating_add(5)
        {
            while let Some(f) = capture.audio_ring().try_pop() {
                verify_frame(f);
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            capture.silence_frames_emitted() >= sil_before + 5,
            "silence pacing must resume smoothly after pause"
        );
        assert_eq!(capture.peak_level_permille(), 0);

        // Phase 4 (Resume): stream #2 starts -> relinks and maintains strictly monotonic PTS
        let (q2, h2) = spawn_sim_browser_playback_stream(&sim_app).expect("spawn stream #2");
        let mut max_peak2 = 0u32;
        let d4 = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < d4 && max_peak2 <= 50 {
            while let Some(f) = capture.audio_ring().try_pop() {
                verify_frame(f);
            }
            max_peak2 = max_peak2.max(capture.peak_level_permille());
            thread::sleep(Duration::from_millis(15));
        }
        assert!(capture.active_link_count() >= 2);
        assert!(
            max_peak2 > 50,
            "expected resumed PCM peak > 50, got {max_peak2}"
        );

        let _ = q2.send(());
        let _ = h2.join();

        // Phase 5 (Teardown): clean fast stop with zero leaked state and idempotent double stop
        let t_stop = std::time::Instant::now();
        capture.stop();
        assert!(
            t_stop.elapsed() < Duration::from_secs(1),
            "standalone stop() must finish cleanly without stalling"
        );
        assert!(!capture.is_running());
        assert_eq!(capture.active_link_count(), 0);
        assert_eq!(capture.peak_level_permille(), 0);
        capture.stop();
    }

    #[test]
    fn test_live_standalone_default_sink_monitor_44k1_no_mutation_and_teardown() {
        let _sink_lock = DEFAULT_SINK_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if list_audio_targets().is_err() {
            eprintln!(
                "[skip] live standalone default sink monitor test skipped (daemon unavailable)"
            );
            return;
        }

        let (orig_default, _) =
            query_default_configured_sink().expect("query original default sink");

        let cfg = StandaloneAudioCaptureConfig::default_sink_monitor().with_alac_44k1();
        let mut capture = PipeWireAudioCapture::start_audio_only(cfg)
            .expect("start standalone 44.1 kHz default sink monitor");
        assert!(capture.is_running());
        assert_eq!(capture.sample_rate(), AUDIO_SAMPLE_RATE);
        assert!(!capture.uses_virtual_sink());
        assert!(capture.uses_silence_pacing());

        let mut frames = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_millis(900);
        while std::time::Instant::now() < deadline && frames.len() < 12 {
            while let Some(f) = capture.audio_ring().try_pop() {
                frames.push(f);
            }
            thread::sleep(Duration::from_millis(15));
        }

        assert!(
            frames.len() >= 8,
            "default sink monitor must emit continuous 44.1 kHz frames even when desktop is idle, got {}",
            frames.len()
        );
        for (idx, f) in frames.iter().enumerate() {
            assert_eq!(f.sequence, idx as u64);
            assert_eq!(f.sample_rate, AUDIO_SAMPLE_RATE);
            assert_eq!(f.channels, ALAC_CHANNELS);
            assert_eq!(f.samples_per_channel, ALAC_FRAME_SAMPLES);
            assert_eq!(f.payload.len(), RAW_PCM_FRAME_BYTES);
            assert_eq!(f.format, AudioFormat::PcmS16Le);
            if idx > 0 {
                assert!(
                    f.pts_ns > frames[idx - 1].pts_ns,
                    "44.1 kHz monitor pts_ns must be strictly monotonic"
                );
            }
        }

        capture.stop();
        assert!(!capture.is_running());
        assert_eq!(capture.monitored_sink_node_id(), None);
        assert_eq!(capture.active_link_count(), 0);

        let (after_default, _) =
            query_default_configured_sink().expect("query default sink after monitor stop");
        assert_eq!(
            after_default, orig_default,
            "DefaultSinkMonitor must be strictly read-only and never mutate default.configured.audio.sink"
        );
    }
}
