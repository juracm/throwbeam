// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pure-Rust (`#![forbid(unsafe_code)]`) AirPlay 2 NTP timing protocol (`0xD2`/`0xD3`)
//! state machine, UDP request/response loop, and PTP-to-NTP fallback types.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::airplay2::ptp::{
    pack_ntp_timing_response, TimingClock, NTP_TIMING_PACKET_LEN, NTP_TIMING_REQ_PAYLOAD_TYPE,
    NTP_TIMING_RESP_PAYLOAD_TYPE, PTP_SYNC_FIRST_SEQ_WORD,
};
use crate::error::CoreError;
use crate::sans_io::{TimestampNs, TimingMode, TimingProtocolPreference};

/// Default periodic outbound NTP `0xD2` timing probe interval (`3.0 s` in nanoseconds).
pub const NTP_TIMING_PROBE_INTERVAL_NS: TimestampNs = 3_000_000_000;
/// Maximum queued outbound UDP datagrams buffered in [`NtpTimingMachine`].
pub const MAX_NTP_OUT_QUEUE: usize = 64;
/// Maximum inbound `0xD2`/`0x52` NTP timing responses emitted per second per responder.
pub const MAX_NTP_RESPONSES_PER_SEC: u32 = 32;

/// Active AirPlay 2 clock synchronization transport protocol for UI, CLI, and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TimingProtocol {
    /// IEEE 1588 / AirPlay 2 PTP (`timingProtocol = "PTP"`, `28`-byte `0xD7` `TimeAnnounce`).
    Ptp,
    /// AirPlay 2 NTP (`timingProtocol = "NTP"`, UDP `0xD2`/`0xD3` timing + `20`-byte `0xD4` `TimeAnnounce`).
    Ntp,
}

impl TimingProtocol {
    /// Returns the wire-format AirPlay 2 `timingProtocol` string (`"PTP"` or `"NTP"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ptp => "PTP",
            Self::Ntp => "NTP",
        }
    }

    /// Concise display badge label (`"PTP"` or `"NTP"`).
    #[inline]
    pub const fn label(self) -> &'static str {
        self.as_str()
    }

    #[inline]
    pub const fn is_ptp(self) -> bool {
        matches!(self, Self::Ptp)
    }

    #[inline]
    pub const fn is_ntp(self) -> bool {
        matches!(self, Self::Ntp)
    }

    /// Maps a detailed [`TimingMode`] to its active [`TimingProtocol`].
    #[inline]
    pub const fn from_timing_mode(mode: TimingMode) -> Self {
        match mode {
            TimingMode::Ptp | TimingMode::PtpConfirmed => Self::Ptp,
            TimingMode::Ntp | TimingMode::NtpFallback => Self::Ntp,
        }
    }
}

impl From<TimingMode> for TimingProtocol {
    #[inline]
    fn from(mode: TimingMode) -> Self {
        Self::from_timing_mode(mode)
    }
}

impl fmt::Display for TimingProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Diagnostic reason describing why a session is operating on AirPlay 2 NTP timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TimingFallbackReason {
    /// NTP was configured as the primary timing protocol.
    PrimaryConfigured,
    /// Receiver did not advertise `AirPlayFeatures::SUPPORTS_PTP` (bit 41).
    ReceiverLacksPtp,
    /// Receiver rejected or downgraded Phase 1 `"timingProtocol": "PTP"` `SETUP`.
    ReceiverRejectedPtpSetup { status: u16 },
    /// Local PTP UDP port bind or clock synchronization failed, falling back to NTP.
    LocalPtpSyncFailed,
}

impl TimingFallbackReason {
    /// Human-readable diagnostic summary.
    pub fn description(self) -> String {
        match self {
            Self::PrimaryConfigured => "NTP selected as primary timing protocol".to_string(),
            Self::ReceiverLacksPtp => {
                "receiver does not advertise PTP support (bit 41); using NTP".to_string()
            }
            Self::ReceiverRejectedPtpSetup { status } => format!(
                "receiver rejected/downgraded PTP Phase 1 SETUP (status {status}); fell back to NTP"
            ),
            Self::LocalPtpSyncFailed => {
                "local PTP UDP bind or synchronization failed; fell back to NTP".to_string()
            }
        }
    }
}

impl fmt::Display for TimingFallbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.description())
    }
}

/// Returns `true` when `timing_pref` allows automatic fallback from PTP to NTP and fallback has
/// not already occurred.
#[inline]
pub const fn can_fallback_to_ntp(
    timing_pref: TimingProtocolPreference,
    already_fell_back_to_ntp: bool,
) -> bool {
    !already_fell_back_to_ntp
        && matches!(
            timing_pref,
            TimingProtocolPreference::PtpWithNtpFallback
                | TimingProtocolPreference::NtpWithPtpFallback
        )
}

/// Decoded 32-byte AirPlay 2 NTP timing request (`0xD2`/`0x52`) or response (`0xD3`/`0x53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtpTimingPacket {
    pub payload_type: u8,
    pub sequence: u16,
    /// Client transmit timestamp (`T1`) echoed in `0xD3` responses (`0` in `0xD2` requests).
    pub originate_ntp: u64,
    /// Responder arrival timestamp (`T2`) in `0xD3` responses (`0` in `0xD2` requests).
    pub receive_ntp: u64,
    /// Sender/responder transmit timestamp (`T1` in `0xD2` requests, `T3` in `0xD3` responses).
    pub transmit_ntp: u64,
}

impl NtpTimingPacket {
    /// Returns `true` when this packet is an NTP timing request (`0xD2` or `0x52`).
    #[inline]
    pub const fn is_request(self) -> bool {
        self.payload_type == NTP_TIMING_REQ_PAYLOAD_TYPE
            || self.payload_type == (NTP_TIMING_REQ_PAYLOAD_TYPE & 0x7F)
    }

    /// Returns `true` when this packet is an NTP timing response (`0xD3` or `0x53`).
    #[inline]
    pub const fn is_response(self) -> bool {
        self.payload_type == NTP_TIMING_RESP_PAYLOAD_TYPE
            || self.payload_type == (NTP_TIMING_RESP_PAYLOAD_TYPE & 0x7F)
    }

    /// Decodes a 32-byte AirPlay 2 NTP timing request (`0xD2`/`0x52`) or response (`0xD3`/`0x53`).
    pub fn unpack(data: &[u8]) -> Result<Self, CoreError> {
        if data.len() != NTP_TIMING_PACKET_LEN {
            return Err(CoreError::ProtocolParse(format!(
                "invalid NTP timing packet length: {} bytes (expected exact {NTP_TIMING_PACKET_LEN})",
                data.len()
            )));
        }
        if (data[0] & 0xC0) != 0x80 {
            return Err(CoreError::ProtocolParse(format!(
                "invalid NTP timing RTP version byte 0x{:02x} (expected version 2)",
                data[0]
            )));
        }
        let pt = data[1];
        let valid_pt = matches!(
            pt,
            NTP_TIMING_REQ_PAYLOAD_TYPE | 0x52 | NTP_TIMING_RESP_PAYLOAD_TYPE | 0x53
        );
        if !valid_pt {
            return Err(CoreError::ProtocolParse(format!(
                "unexpected NTP timing payload type 0x{pt:02x}"
            )));
        }
        Ok(Self {
            payload_type: pt,
            sequence: u16::from_be_bytes([data[2], data[3]]),
            originate_ntp: u64::from_be_bytes([
                data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
            ]),
            receive_ntp: u64::from_be_bytes([
                data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23],
            ]),
            transmit_ntp: u64::from_be_bytes([
                data[24], data[25], data[26], data[27], data[28], data[29], data[30], data[31],
            ]),
        })
    }

    /// Packs a 32-byte AirPlay 2 NTP timing request (`PT = 0xD2`) with explicit sequence and `T1`.
    pub fn pack_request(sequence: u16, tx_ntp_compact: u64) -> [u8; NTP_TIMING_PACKET_LEN] {
        let mut pkt = [0u8; NTP_TIMING_PACKET_LEN];
        pkt[0] = 0x80;
        pkt[1] = NTP_TIMING_REQ_PAYLOAD_TYPE;
        pkt[2..4].copy_from_slice(&sequence.to_be_bytes());
        pkt[24..32].copy_from_slice(&tx_ntp_compact.to_be_bytes());
        pkt
    }
}

/// Measured RFC 5905 four-timestamp NTP round-trip delay and signed clock offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtpClockSample {
    /// Network round-trip delay `(T4 - T1) - (T3 - T2)` in nanoseconds.
    pub rtt_ns: u64,
    /// Estimated peer-minus-local clock offset `((T2 - T1) + (T3 - T4)) / 2` in nanoseconds.
    pub offset_ns: i64,
}

#[inline]
fn signed_ntp_compact_diff_ns(lhs: u64, rhs: u64) -> i128 {
    // RFC 5905 modular signed 64-bit Q32.32 difference across Era 0 -> Era 1 (2036) rollover.
    let diff = i128::from(lhs.wrapping_sub(rhs) as i64);
    // Q32.32 fixed point -> nanoseconds: diff * 10^9 / 2^32.
    (diff * 1_000_000_000i128) / (1i128 << 32)
}

/// Computes RFC 5905 round-trip delay and signed clock offset from Q32.32 NTP timestamps
/// `(T1 originate, T2 server receive, T3 server transmit, T4 client arrival)`.
pub fn compute_ntp_sample(
    t1_originate: u64,
    t2_receive: u64,
    t3_transmit: u64,
    t4_arrival: u64,
) -> NtpClockSample {
    let total_ns = signed_ntp_compact_diff_ns(t4_arrival, t1_originate);
    let proc_ns = signed_ntp_compact_diff_ns(t3_transmit, t2_receive).max(0);
    let rtt_ns = (total_ns - proc_ns).clamp(0, i128::from(u64::MAX)) as u64;

    let leg_a = signed_ntp_compact_diff_ns(t2_receive, t1_originate);
    let leg_b = signed_ntp_compact_diff_ns(t3_transmit, t4_arrival);
    let offset_ns = ((leg_a + leg_b) / 2).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

    NtpClockSample { rtt_ns, offset_ns }
}

/// Pure `sans-I/O` AirPlay 2 NTP timing protocol state machine (`0xD2` <-> `0xD3`).
///
/// Handles both directions of AirPlay 2 UDP timing synchronization:
/// - **Responder path:** Answers every incoming `0xD2`/`0x52` probe from the receiver with a
///   strictly monotonic `0xD3` response (`T3 >= T2 + 1`) back to the probe's UDP `src_port`.
/// - **Prober path:** Sends initial NAT/conntrack pinhole + periodic `0xD2` probes to the
///   receiver's advertised `"timingPort"`, measuring round-trip delay and clock offset on `0xD3`.
pub struct NtpTimingMachine {
    clock: Arc<TimingClock>,
    remote_timing_port: u16,
    probe_interval_ns: TimestampNs,
    next_probe_ns: Option<TimestampNs>,
    next_sequence: u16,
    requests_received: u64,
    responses_sent: u64,
    probes_sent: u64,
    responses_received: u64,
    last_sent_t1: Option<u64>,
    last_sample: Option<NtpClockSample>,
    min_rtt_ns: Option<u64>,
    resp_window_start_ns: Option<TimestampNs>,
    resp_in_window: u32,
    out_queue: VecDeque<(u16, Vec<u8>)>,
}

impl NtpTimingMachine {
    /// Creates a new `NtpTimingMachine` backed by `clock` targeting `remote_timing_port`.
    pub fn new(clock: Arc<TimingClock>, remote_timing_port: u16) -> Self {
        Self {
            clock,
            remote_timing_port,
            probe_interval_ns: NTP_TIMING_PROBE_INTERVAL_NS,
            next_probe_ns: None,
            next_sequence: PTP_SYNC_FIRST_SEQ_WORD,
            requests_received: 0,
            responses_sent: 0,
            probes_sent: 0,
            responses_received: 0,
            last_sent_t1: None,
            last_sample: None,
            min_rtt_ns: None,
            resp_window_start_ns: None,
            resp_in_window: 0,
            out_queue: VecDeque::new(),
        }
    }

    /// Updates the receiver's advertised UDP `"timingPort"`.
    pub fn set_remote_timing_port(&mut self, port: u16) {
        self.remote_timing_port = port;
    }

    /// Returns the receiver's advertised UDP `"timingPort"` (`0` if unknown).
    #[inline]
    pub const fn remote_timing_port(&self) -> u16 {
        self.remote_timing_port
    }

    /// Sets the periodic outbound `0xD2` probe interval (clamped to `>= 250 ms`).
    pub fn set_probe_interval_ns(&mut self, interval_ns: TimestampNs) {
        self.probe_interval_ns = interval_ns.max(250_000_000);
    }

    /// Starts periodic outbound `0xD2` probing at `now_ns` (immediately queuing a hole-punch probe
    /// when `remote_timing_port > 0`).
    pub fn start(&mut self, now_ns: TimestampNs) {
        if self.remote_timing_port > 0 {
            self.queue_probe(now_ns, self.remote_timing_port);
            self.next_probe_ns = Some(now_ns.saturating_add(self.probe_interval_ns));
        }
    }

    /// Queues a single outbound `0xD2` timing request to `target_port`.
    pub fn queue_probe(&mut self, now_ns: TimestampNs, target_port: u16) {
        if target_port == 0 || self.out_queue.len() >= MAX_NTP_OUT_QUEUE {
            return;
        }
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let t1 = self.clock.now_ntp_compact_at(now_ns);
        let pkt = NtpTimingPacket::pack_request(seq, t1);
        self.last_sent_t1 = Some(t1);
        self.probes_sent = self.probes_sent.saturating_add(1);
        self.out_queue.push_back((target_port, pkt.to_vec()));
    }

    /// Processes an inbound UDP datagram received on `TimingUdp`.
    ///
    /// - On `0xD2`/`0x52` request: queues a strictly monotonic `0xD3` reply to `src_port`
    ///   (subject to [`MAX_NTP_RESPONSES_PER_SEC`] and [`MAX_NTP_OUT_QUEUE`]).
    /// - On `0xD3`/`0x53` response: computes and records the RFC 5905 [`NtpClockSample`].
    pub fn handle_datagram(
        &mut self,
        now_ns: TimestampNs,
        src_port: u16,
        data: &[u8],
    ) -> Result<Option<NtpClockSample>, CoreError> {
        let parsed = NtpTimingPacket::unpack(data)?;
        if parsed.is_request() {
            self.requests_received = self.requests_received.saturating_add(1);
            let reset_window = self
                .resp_window_start_ns
                .is_none_or(|start| now_ns.saturating_sub(start) >= 1_000_000_000);
            if reset_window {
                self.resp_window_start_ns = Some(now_ns);
                self.resp_in_window = 0;
            }
            if self.resp_in_window >= MAX_NTP_RESPONSES_PER_SEC
                || self.out_queue.len() >= MAX_NTP_OUT_QUEUE
            {
                return Ok(None);
            }
            let rx_ntp = self.clock.now_ntp_compact_at(now_ns);
            let tx_ntp = self
                .clock
                .now_ntp_compact_at(now_ns)
                .max(rx_ntp.saturating_add(1));
            if let Some(reply) = pack_ntp_timing_response(data, rx_ntp, tx_ntp) {
                let target = if src_port > 0 {
                    src_port
                } else {
                    self.remote_timing_port
                };
                if target > 0 {
                    self.resp_in_window = self.resp_in_window.saturating_add(1);
                    self.responses_sent = self.responses_sent.saturating_add(1);
                    self.out_queue.push_back((target, reply.to_vec()));
                }
            }
            return Ok(None);
        }

        if parsed.is_response()
            && self.last_sent_t1 == Some(parsed.originate_ntp)
            && parsed.receive_ntp > 0
            && parsed.transmit_ntp > 0
        {
            self.last_sent_t1 = None;
            self.responses_received = self.responses_received.saturating_add(1);
            let t4 = self.clock.now_ntp_compact_at(now_ns);
            let sample = compute_ntp_sample(
                parsed.originate_ntp,
                parsed.receive_ntp,
                parsed.transmit_ntp,
                t4,
            );
            self.last_sample = Some(sample);
            self.min_rtt_ns = Some(
                self.min_rtt_ns
                    .map_or(sample.rtt_ns, |prev| prev.min(sample.rtt_ns)),
            );
            return Ok(Some(sample));
        }

        Ok(None)
    }

    /// Returns the next periodic probe deadline (`TimestampNs`), if active.
    pub fn poll_timeout(&self) -> Option<TimestampNs> {
        self.next_probe_ns
    }

    /// Advances the periodic outbound `0xD2` timing probe schedule.
    pub fn handle_timeout(&mut self, now_ns: TimestampNs) {
        if let Some(deadline) = self.next_probe_ns {
            if now_ns >= deadline && self.remote_timing_port > 0 {
                self.queue_probe(now_ns, self.remote_timing_port);
                self.next_probe_ns = Some(now_ns.saturating_add(self.probe_interval_ns));
            }
        }
    }

    /// Pops the next outbound `(dest_port, datagram_bytes)` to transmit on `TimingUdp`.
    pub fn poll_datagram(&mut self) -> Option<(u16, Vec<u8>)> {
        self.out_queue.pop_front()
    }

    #[inline]
    pub const fn requests_received(&self) -> u64 {
        self.requests_received
    }

    #[inline]
    pub const fn responses_sent(&self) -> u64 {
        self.responses_sent
    }

    #[inline]
    pub const fn probes_sent(&self) -> u64 {
        self.probes_sent
    }

    #[inline]
    pub const fn responses_received(&self) -> u64 {
        self.responses_received
    }

    #[inline]
    pub const fn last_sample(&self) -> Option<NtpClockSample> {
        self.last_sample
    }

    #[inline]
    pub const fn min_rtt_ns(&self) -> Option<u64> {
        self.min_rtt_ns
    }
}

#[inline]
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xFFFF {
                let [a, b] = segs[6].to_be_bytes();
                let [c, d] = segs[7].to_be_bytes();
                IpAddr::V4(Ipv4Addr::new(a, b, c, d))
            } else {
                IpAddr::V6(v6)
            }
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[inline]
pub(crate) fn ips_match(a: IpAddr, b: IpAddr) -> bool {
    canonical_ip(a) == canonical_ip(b)
}

#[inline]
fn loopback_wakeup_addr(bound: SocketAddr) -> SocketAddr {
    let ip = match bound.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    SocketAddr::new(ip, bound.port())
}

#[inline]
fn poke_wakeup(wake_addr: Option<SocketAddr>) {
    let Some(target) = wake_addr else {
        return;
    };
    let bind_addr = if target.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    };
    if let Ok(poke) = UdpSocket::bind(bind_addr) {
        let _ = poke.send_to(&[0u8; 1], target);
    }
}

/// Pure-Rust (`#![forbid(unsafe_code)]`) UDP NTP timing request/response background loop.
///
/// Answers incoming `0xD2` timing requests with monotonic `0xD3` replies and optionally emits
/// periodic outbound `0xD2` probes to a receiver's `timingPort`, recording measured RTT/offset.
pub struct NtpTimingUdpLoop {
    local_port: u16,
    socket: Option<UdpSocket>,
    clock: Arc<TimingClock>,
    remote_addr: Arc<Mutex<Option<SocketAddr>>>,
    last_sent_probe: Arc<Mutex<Option<(IpAddr, u64)>>>,
    last_sample: Arc<Mutex<Option<NtpClockSample>>>,
    wake_addr: Option<SocketAddr>,
    stop_flag: Arc<AtomicBool>,
    responses_sent: Arc<AtomicU64>,
    probes_sent: Arc<AtomicU64>,
    responses_received: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl NtpTimingUdpLoop {
    /// Binds an unprivileged ephemeral UDP port and starts the pure-Rust NTP timing loop.
    pub fn bind_and_start(
        bind_ipv6: bool,
        remote_timing_addr: Option<SocketAddr>,
        clock: Arc<TimingClock>,
    ) -> Result<Self, CoreError> {
        let bind_addr = if bind_ipv6 { "[::]:0" } else { "0.0.0.0:0" };
        let socket = UdpSocket::bind(bind_addr)?;
        Self::start_with_socket(socket, remote_timing_addr, clock)
    }

    /// Starts the pure-Rust NTP timing loop over an already-bound `UdpSocket`.
    pub fn start_with_socket(
        socket: UdpSocket,
        remote_timing_addr: Option<SocketAddr>,
        clock: Arc<TimingClock>,
    ) -> Result<Self, CoreError> {
        let bound_addr = socket.local_addr()?;
        let local_port = bound_addr.port();
        let wake_addr = Some(loopback_wakeup_addr(bound_addr));
        socket.set_nonblocking(false)?;
        socket.set_write_timeout(Some(Duration::from_millis(200)))?;
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        let tx_socket = socket.try_clone()?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let responses_sent = Arc::new(AtomicU64::new(0));
        let probes_sent = Arc::new(AtomicU64::new(0));
        let responses_received = Arc::new(AtomicU64::new(0));
        let remote_addr = Arc::new(Mutex::new(remote_timing_addr));
        let last_sent_probe: Arc<Mutex<Option<(IpAddr, u64)>>> = Arc::new(Mutex::new(None));
        let last_sample = Arc::new(Mutex::new(None));

        let stop_bg = Arc::clone(&stop_flag);
        let resp_sent_bg = Arc::clone(&responses_sent);
        let probes_sent_bg = Arc::clone(&probes_sent);
        let resp_recv_bg = Arc::clone(&responses_received);
        let remote_bg = Arc::clone(&remote_addr);
        let last_probe_bg = Arc::clone(&last_sent_probe);
        let sample_bg = Arc::clone(&last_sample);
        let clock_bg = Arc::clone(&clock);

        let handle = thread::Builder::new()
            .name("throwbeam-ntp-loop".to_string())
            .spawn(move || {
                let mut buf = [0u8; 512];
                let probe_interval = Duration::from_nanos(NTP_TIMING_PROBE_INTERVAL_NS);
                let mut next_probe = Instant::now() + probe_interval;
                let mut seq = PTP_SYNC_FIRST_SEQ_WORD;
                let mut resp_window_start = Instant::now();
                let mut resp_in_window: u32 = 0;

                while !stop_bg.load(Ordering::Acquire) {
                    if Instant::now() >= next_probe {
                        if let Some(target) = *remote_bg.lock().unwrap_or_else(|e| e.into_inner()) {
                            seq = seq.wrapping_add(1);
                            let t1 = clock_bg.now_ntp_compact();
                            let pkt = NtpTimingPacket::pack_request(seq, t1);
                            *last_probe_bg.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some((target.ip(), t1));
                            if socket.send_to(&pkt, target).is_ok() {
                                probes_sent_bg.fetch_add(1, Ordering::AcqRel);
                            } else {
                                let mut guard =
                                    last_probe_bg.lock().unwrap_or_else(|e| e.into_inner());
                                if *guard == Some((target.ip(), t1)) {
                                    *guard = None;
                                }
                            }
                        }
                        next_probe = Instant::now() + probe_interval;
                    }

                    match socket.recv_from(&mut buf) {
                        Ok((n, src)) if n == NTP_TIMING_PACKET_LEN && (buf[0] & 0xC0) == 0x80 => {
                            let expected_remote =
                                *remote_bg.lock().unwrap_or_else(|e| e.into_inner());
                            let remote_ip_ok =
                                expected_remote.is_none_or(|r| ips_match(src.ip(), r.ip()));
                            if !remote_ip_ok {
                                continue;
                            }
                            if matches!(buf[1], NTP_TIMING_REQ_PAYLOAD_TYPE | 0x52) {
                                let now_inst = Instant::now();
                                if now_inst.saturating_duration_since(resp_window_start)
                                    >= Duration::from_secs(1)
                                {
                                    resp_window_start = now_inst;
                                    resp_in_window = 0;
                                }
                                if resp_in_window >= MAX_NTP_RESPONSES_PER_SEC {
                                    continue;
                                }
                                let rx_ntp = clock_bg.now_ntp_compact();
                                let tx_ntp =
                                    clock_bg.now_ntp_compact().max(rx_ntp.saturating_add(1));
                                if let Some(reply) =
                                    pack_ntp_timing_response(&buf[..n], rx_ntp, tx_ntp)
                                {
                                    if socket.send_to(&reply, src).is_ok() {
                                        resp_in_window = resp_in_window.saturating_add(1);
                                        resp_sent_bg.fetch_add(1, Ordering::AcqRel);
                                    }
                                }
                            } else if matches!(buf[1], NTP_TIMING_RESP_PAYLOAD_TYPE | 0x53) {
                                if let Ok(pkt) = NtpTimingPacket::unpack(&buf[..n]) {
                                    let matched_probe = if pkt.receive_ntp > 0
                                        && pkt.transmit_ntp > 0
                                    {
                                        let mut guard =
                                            last_probe_bg.lock().unwrap_or_else(|e| e.into_inner());
                                        match *guard {
                                            Some((probe_ip, expected_t1))
                                                if ips_match(src.ip(), probe_ip)
                                                    && pkt.originate_ntp == expected_t1 =>
                                            {
                                                *guard = None;
                                                true
                                            }
                                            _ => false,
                                        }
                                    } else {
                                        false
                                    };
                                    if matched_probe {
                                        let t4 = clock_bg.now_ntp_compact();
                                        let sample = compute_ntp_sample(
                                            pkt.originate_ntp,
                                            pkt.receive_ntp,
                                            pkt.transmit_ntp,
                                            t4,
                                        );
                                        *sample_bg.lock().unwrap_or_else(|e| e.into_inner()) =
                                            Some(sample);
                                        resp_recv_bg.fetch_add(1, Ordering::AcqRel);
                                    }
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut => {}
                        Err(_) => {
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                }
            })
            .map_err(|e| CoreError::Network(format!("failed to spawn NTP timing loop: {e}")))?;

        Ok(Self {
            local_port,
            socket: Some(tx_socket),
            clock,
            remote_addr,
            last_sent_probe,
            last_sample,
            wake_addr,
            stop_flag,
            responses_sent,
            probes_sent,
            responses_received,
            thread: Some(handle),
        })
    }

    /// Returns the locally bound UDP port advertised as `"timingPort"` in Phase 1 `SETUP`.
    #[inline]
    pub const fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Updates the receiver's remote UDP timing address for periodic probes.
    pub fn set_remote_timing_addr(&self, addr: Option<SocketAddr>) {
        *self.remote_addr.lock().unwrap_or_else(|e| e.into_inner()) = addr;
    }

    /// Sends an immediate outbound `0xD2` NTP timing request to `remote_addr` (also opening a
    /// stateful firewall pinhole for inbound receiver probes).
    pub fn send_probe(&self, remote_addr: SocketAddr) -> Result<(), CoreError> {
        let Some(socket) = self.socket.as_ref() else {
            return Err(CoreError::Network(
                "NTP timing loop socket is closed".to_string(),
            ));
        };
        let t1 = self.clock.now_ntp_compact();
        let pkt = NtpTimingPacket::pack_request(PTP_SYNC_FIRST_SEQ_WORD, t1);
        *self
            .last_sent_probe
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((remote_addr.ip(), t1));
        if let Err(e) = socket.send_to(&pkt, remote_addr) {
            let mut guard = self
                .last_sent_probe
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if *guard == Some((remote_addr.ip(), t1)) {
                *guard = None;
            }
            return Err(CoreError::from(e));
        }
        self.probes_sent.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub fn responses_sent(&self) -> u64 {
        self.responses_sent.load(Ordering::Acquire)
    }

    pub fn probes_sent(&self) -> u64 {
        self.probes_sent.load(Ordering::Acquire)
    }

    pub fn responses_received(&self) -> u64 {
        self.responses_received.load(Ordering::Acquire)
    }

    pub fn last_sample(&self) -> Option<NtpClockSample> {
        *self.last_sample.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            poke_wakeup(self.wake_addr);
            let _ = handle.join();
        }
        self.socket = None;
    }
}

impl Drop for NtpTimingUdpLoop {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airplay2::ptp::{compact_timestamp_from_ns, NTP_EPOCH_OFFSET_SECS};

    #[test]
    fn test_timing_protocol_mapping_and_fallback_predicate() {
        assert_eq!(
            TimingProtocol::from_timing_mode(TimingMode::Ptp),
            TimingProtocol::Ptp
        );
        assert_eq!(
            TimingProtocol::from_timing_mode(TimingMode::PtpConfirmed),
            TimingProtocol::Ptp
        );
        assert_eq!(
            TimingProtocol::from_timing_mode(TimingMode::Ntp),
            TimingProtocol::Ntp
        );
        assert_eq!(
            TimingProtocol::from_timing_mode(TimingMode::NtpFallback),
            TimingProtocol::Ntp
        );
        assert_eq!(TimingProtocol::Ptp.as_str(), "PTP");
        assert_eq!(TimingProtocol::Ntp.as_str(), "NTP");
        assert!(TimingProtocol::Ptp.is_ptp());
        assert!(TimingProtocol::Ntp.is_ntp());

        assert!(can_fallback_to_ntp(
            TimingProtocolPreference::PtpWithNtpFallback,
            false
        ));
        assert!(!can_fallback_to_ntp(
            TimingProtocolPreference::PtpWithNtpFallback,
            true
        ));
        assert!(!can_fallback_to_ntp(
            TimingProtocolPreference::PtpOnly,
            false
        ));
        assert!(!can_fallback_to_ntp(
            TimingProtocolPreference::NtpOnly,
            false
        ));
    }

    #[test]
    fn test_ntp_four_timestamp_rtt_and_offset_calculation() {
        let base_ntp = NTP_EPOCH_OFFSET_SECS << 32;
        let t1 = base_ntp + compact_timestamp_from_ns(10_000_000_000); // 10.000 s
                                                                       // Peer clock is +50 ms ahead, 2 ms uplink, 1 ms processing, 2 ms downlink (RTT = 4 ms)
        let t2 = base_ntp + compact_timestamp_from_ns(10_052_000_000); // 10.052 s
        let t3 = base_ntp + compact_timestamp_from_ns(10_053_000_000); // 10.053 s
        let t4 = base_ntp + compact_timestamp_from_ns(10_005_000_000); // 10.005 s

        let sample = compute_ntp_sample(t1, t2, t3, t4);
        assert!(
            sample.rtt_ns.abs_diff(4_000_000) <= 10,
            "expected ~4 ms RTT, got {} ns",
            sample.rtt_ns
        );
        assert!(
            (sample.offset_ns - 50_000_000).abs() <= 10,
            "expected ~+50 ms offset, got {} ns",
            sample.offset_ns
        );
    }

    #[test]
    fn test_ntp_timing_machine_sans_io_responder_and_prober() {
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut machine = NtpTimingMachine::new(Arc::clone(&clock), 53_500);
        machine.start(1_000_000_000);
        assert_eq!(machine.probes_sent(), 1);

        let (dest, probe_bytes) = machine.poll_datagram().expect("initial 0xD2 probe");
        assert_eq!(dest, 53_500);
        let probe = NtpTimingPacket::unpack(&probe_bytes).expect("unpack probe");
        assert!(probe.is_request());
        assert!(probe.transmit_ntp > 0);

        // Simulate receiver answering our probe with 0xD3
        let rx_t2 = probe
            .transmit_ntp
            .saturating_add(compact_timestamp_from_ns(2_000_000));
        let tx_t3 = rx_t2.saturating_add(compact_timestamp_from_ns(1_000_000));
        let resp_bytes = pack_ntp_timing_response(&probe_bytes, rx_t2, tx_t3).expect("pack 0xD3");
        let sample = machine
            .handle_datagram(1_005_000_000, 53_500, &resp_bytes)
            .expect("handle 0xD3")
            .expect("computed sample");
        assert_eq!(machine.responses_received(), 1);
        assert!(sample.rtt_ns.abs_diff(4_000_000) <= 100);

        // Simulate receiver sending an inbound 0xD2 timing request from ephemeral port 41234
        let tv_req = NtpTimingPacket::pack_request(0x0042, 0xE800_0001_2233_4455);
        assert!(machine
            .handle_datagram(2_000_000_000, 41_234, &tv_req)
            .expect("handle inbound 0xD2")
            .is_none());
        assert_eq!(machine.requests_received(), 1);
        assert_eq!(machine.responses_sent(), 1);

        let (reply_port, reply_bytes) = machine.poll_datagram().expect("0xD3 reply");
        assert_eq!(reply_port, 41_234);
        let reply = NtpTimingPacket::unpack(&reply_bytes).expect("unpack 0xD3 reply");
        assert!(reply.is_response());
        assert_eq!(reply.sequence, 0x0042);
        assert_eq!(reply.originate_ntp, 0xE800_0001_2233_4455);
        assert!(reply.transmit_ntp > reply.receive_ntp);
    }

    #[test]
    fn test_ntp_timing_udp_loop_roundtrip_pure_safe_rust() {
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut loop_hdl =
            NtpTimingUdpLoop::bind_and_start(false, None, Arc::clone(&clock)).expect("start loop");
        let port = loop_hdl.local_port();
        assert!(port > 0);

        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        peer.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set timeout");
        let req = NtpTimingPacket::pack_request(0x0009, 0xE800_0010_0000_1234);
        peer.send_to(&req, ("127.0.0.1", port)).expect("send 0xD2");

        let mut rx = [0u8; 64];
        let (n, _) = peer.recv_from(&mut rx).expect("recv 0xD3");
        let resp = NtpTimingPacket::unpack(&rx[..n]).expect("unpack 0xD3");
        assert!(resp.is_response());
        assert_eq!(resp.sequence, 0x0009);
        assert_eq!(resp.originate_ntp, 0xE800_0010_0000_1234);
        assert!(resp.transmit_ntp > resp.receive_ntp);

        loop_hdl.stop();
        assert_eq!(loop_hdl.responses_sent(), 1);
    }

    #[test]
    fn test_ntp_rfc5905_2036_era_rollover_modular_diff() {
        // Era 0 -> Era 1 (year 2036) Q32.32 rollover:
        // T1 is 5 ms before 2^64 wrap; peer clock is +10 ms ahead (already wrapped into Era 1),
        // with 2 ms uplink, 1 ms processing, 2 ms downlink (RTT = 4 ms).
        let t1 = 0u64.wrapping_sub(compact_timestamp_from_ns(5_000_000));
        let t2 = t1.wrapping_add(compact_timestamp_from_ns(12_000_000));
        let t3 = t2.wrapping_add(compact_timestamp_from_ns(1_000_000));
        let t4 = t1.wrapping_add(compact_timestamp_from_ns(5_000_000));
        assert!(t1 > t2 && t2 < t3 && t4 < t1);

        let sample_ahead = compute_ntp_sample(t1, t2, t3, t4);
        assert!(
            sample_ahead.rtt_ns.abs_diff(4_000_000) <= 10,
            "2036 rollover RTT must be ~4 ms, got {} ns",
            sample_ahead.rtt_ns
        );
        assert!(
            (sample_ahead.offset_ns - 10_000_000).abs() <= 10,
            "2036 rollover offset must be ~+10 ms, got {} ns",
            sample_ahead.offset_ns
        );

        // Reverse direction: local clock already in Era 1 (+5 ms past wrap), peer clock is -10 ms
        // behind (still in Era 0 before wrap), same 4 ms RTT.
        let t1_b = compact_timestamp_from_ns(5_000_000);
        let t2_b = t1_b.wrapping_sub(compact_timestamp_from_ns(8_000_000));
        let t3_b = t2_b.wrapping_add(compact_timestamp_from_ns(1_000_000));
        let t4_b = t1_b.wrapping_add(compact_timestamp_from_ns(5_000_000));
        assert!(t2_b > t1_b && t3_b > t4_b);

        let sample_behind = compute_ntp_sample(t1_b, t2_b, t3_b, t4_b);
        assert!(
            sample_behind.rtt_ns.abs_diff(4_000_000) <= 10,
            "2036 negative-offset rollover RTT must be ~4 ms, got {} ns",
            sample_behind.rtt_ns
        );
        assert!(
            (sample_behind.offset_ns - (-10_000_000)).abs() <= 10,
            "2036 negative-offset rollover must be ~-10 ms, got {} ns",
            sample_behind.offset_ns
        );
    }

    #[test]
    fn test_ntp_timing_machine_rejects_unsolicited_mismatched_and_replayed_0xd3() {
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut machine = NtpTimingMachine::new(Arc::clone(&clock), 53_500);

        // 1. Unsolicited 0xD3 before any probe was sent must be ignored.
        let fake_req = NtpTimingPacket::pack_request(1, 0xE800_0001_0000_0000);
        let fake_resp =
            pack_ntp_timing_response(&fake_req, 0xE800_0001_0100_0000, 0xE800_0001_0200_0000)
                .expect("pack fake 0xD3");
        assert!(machine
            .handle_datagram(1_000_000_000, 53_500, &fake_resp)
            .expect("unsolicited ok")
            .is_none());
        assert_eq!(machine.responses_received(), 0);
        assert!(machine.last_sample().is_none());

        // 2. Send a real probe; a 0xD3 with wrong originate_ntp must be rejected without consuming T1.
        machine.start(2_000_000_000);
        let (_, probe_bytes) = machine.poll_datagram().expect("probe");
        let probe = NtpTimingPacket::unpack(&probe_bytes).expect("unpack");
        let wrong_req = NtpTimingPacket::pack_request(probe.sequence, probe.transmit_ntp ^ 0xFF);
        let wrong_resp = pack_ntp_timing_response(
            &wrong_req,
            probe
                .transmit_ntp
                .wrapping_add(compact_timestamp_from_ns(2_000_000)),
            probe
                .transmit_ntp
                .wrapping_add(compact_timestamp_from_ns(3_000_000)),
        )
        .expect("pack wrong 0xD3");
        assert!(machine
            .handle_datagram(2_004_000_000, 53_500, &wrong_resp)
            .expect("wrong t1 ok")
            .is_none());
        assert_eq!(machine.responses_received(), 0);
        assert!(machine.last_sample().is_none());

        // 3. Real matching 0xD3 is accepted.
        let t2 = probe
            .transmit_ntp
            .wrapping_add(compact_timestamp_from_ns(2_000_000));
        let t3 = t2.wrapping_add(compact_timestamp_from_ns(1_000_000));
        let good_resp = pack_ntp_timing_response(&probe_bytes, t2, t3).expect("pack good 0xD3");
        let sample = machine
            .handle_datagram(2_005_000_000, 53_500, &good_resp)
            .expect("good 0xD3 ok")
            .expect("accepted sample");
        assert!(sample.rtt_ns.abs_diff(4_000_000) <= 100);
        assert_eq!(machine.responses_received(), 1);

        // 4. Replaying the same 0xD3 later must NOT overwrite last_sample or inflate responses_received.
        assert!(machine
            .handle_datagram(5_005_000_000, 53_500, &good_resp)
            .expect("replay ok")
            .is_none());
        assert_eq!(machine.responses_received(), 1);
        assert_eq!(machine.last_sample(), Some(sample));
    }

    #[test]
    fn test_ntp_udp_loop_enforces_blocking_socket_and_validates_0xd3_ip_and_t1() {
        // 1. Non-blocking socket passed to start_with_socket MUST be switched to blocking so the
        //    recv loop honors its 50 ms read timeout instead of 100% CPU busy-spinning.
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let raw_sock = UdpSocket::bind("127.0.0.1:0").expect("bind raw sock");
        raw_sock
            .set_nonblocking(true)
            .expect("mark nonblocking before start_with_socket");
        let verify_sock = raw_sock.try_clone().expect("clone sock");

        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind real peer");
        peer.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("peer timeout");
        let peer_addr = peer.local_addr().expect("peer addr");

        let mut loop_hdl =
            NtpTimingUdpLoop::start_with_socket(raw_sock, Some(peer_addr), Arc::clone(&clock))
                .expect("start_with_socket");
        let loop_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, loop_hdl.local_port()));

        // Send a probe to peer and capture the actual transmitted T1.
        loop_hdl.send_probe(peer_addr).expect("send_probe");
        let mut rx_req = [0u8; 64];
        let (req_len, _) = peer.recv_from(&mut rx_req).expect("peer recv 0xD2");
        let req_pkt = NtpTimingPacket::unpack(&rx_req[..req_len]).expect("unpack 0xD2");
        assert!(req_pkt.is_request());

        let t2 = req_pkt
            .transmit_ntp
            .wrapping_add(compact_timestamp_from_ns(2_000_000));
        let t3 = t2.wrapping_add(compact_timestamp_from_ns(1_000_000));

        // 2. Spoofed 0xD3 from a different IP (127.0.0.2) even with matching T1 MUST be rejected.
        let spoof_sock = UdpSocket::bind("127.0.0.2:0").expect("bind spoof ip");
        let valid_payload =
            pack_ntp_timing_response(&rx_req[..req_len], t2, t3).expect("pack valid payload");
        spoof_sock
            .send_to(&valid_payload, loop_addr)
            .expect("send spoofed ip 0xD3");

        // 3. Mismatched originate_ntp from the legitimate peer IP MUST also be rejected.
        let wrong_req = NtpTimingPacket::pack_request(req_pkt.sequence, req_pkt.transmit_ntp ^ 1);
        let wrong_t1_resp =
            pack_ntp_timing_response(&wrong_req, t2, t3).expect("pack wrong T1 0xD3");
        peer.send_to(&wrong_t1_resp, loop_addr)
            .expect("send wrong T1 0xD3");

        thread::sleep(Duration::from_millis(80));
        assert_eq!(
            loop_hdl.responses_received(),
            0,
            "spoofed-IP and wrong-T1 0xD3 replies must be rejected"
        );
        assert!(loop_hdl.last_sample().is_none());

        // 4. Legitimate 0xD3 from expected peer IP with matching T1 MUST be accepted.
        peer.send_to(&valid_payload, loop_addr)
            .expect("send valid 0xD3");
        let deadline = Instant::now() + Duration::from_secs(2);
        while loop_hdl.responses_received() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(loop_hdl.responses_received(), 1);
        assert!(loop_hdl.last_sample().is_some());

        // Stop the loop, then verify the underlying open file description is genuinely blocking
        // with its 50 ms read timeout (would return < 1 ms if O_NONBLOCK were still set).
        // Drain a single 1-byte stop() wakeup poke if the loop thread exited before reading it.
        loop_hdl.stop();
        let mut drain_buf = [0u8; 32];
        let (err, elapsed) = loop {
            let started = Instant::now();
            match verify_sock.recv_from(&mut drain_buf) {
                Ok((1, _)) => continue,
                Ok((n, src)) => {
                    panic!("unexpected {n}-byte datagram from {src} on idle socket")
                }
                Err(err) => break (err, started.elapsed()),
            }
        };
        assert!(
            err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut,
            "unexpected error kind: {err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(25),
            "socket returned in {elapsed:?}; O_NONBLOCK was not cleared by start_with_socket"
        );
    }

    #[test]
    fn test_ntp_packet_strict_length_version_and_machine_rate_and_queue_caps() {
        let valid = NtpTimingPacket::pack_request(7, 0xE800_0001_0000_0000);
        assert!(NtpTimingPacket::unpack(&valid).is_ok());

        // Reject trailing bytes (len != 32)
        let mut oversized = valid.to_vec();
        oversized.push(0xAA);
        assert!(matches!(
            NtpTimingPacket::unpack(&oversized),
            Err(CoreError::ProtocolParse(_))
        ));

        // Reject non-RTP-v2 version bits ((data[0] & 0xC0) != 0x80)
        for bad_v in [0x00u8, 0x40, 0xC0] {
            let mut bad = valid;
            bad[0] = bad_v;
            assert!(
                matches!(
                    NtpTimingPacket::unpack(&bad),
                    Err(CoreError::ProtocolParse(_))
                ),
                "version byte 0x{bad_v:02x} must be rejected"
            );
        }

        // Per-second rate cap on inbound 0xD2 requests in NtpTimingMachine
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);
        let mut m = NtpTimingMachine::new(Arc::clone(&clock), 55_000);
        for i in 0..80u64 {
            m.handle_datagram(1_000_000_000 + i * 1_000_000, 55_000, &valid)
                .expect("handle valid 0xD2");
        }
        assert_eq!(m.requests_received(), 80);
        assert_eq!(
            m.responses_sent(),
            u64::from(MAX_NTP_RESPONSES_PER_SEC),
            "single-second 0xD2 flood must cap responses at MAX_NTP_RESPONSES_PER_SEC"
        );

        // Queue cap across multiple seconds without draining poll_datagram()
        for sec in 2..8u64 {
            for i in 0..40u64 {
                m.handle_datagram(sec * 1_000_000_000 + i * 1_000_000, 55_000, &valid)
                    .expect("handle 0xD2 across seconds");
            }
        }
        let mut drained = 0usize;
        while m.poll_datagram().is_some() {
            drained += 1;
        }
        assert_eq!(
            drained, MAX_NTP_OUT_QUEUE,
            "NtpTimingMachine::out_queue must never exceed MAX_NTP_OUT_QUEUE (64)"
        );
    }

    #[test]
    fn test_ntp_udp_loop_drops_spoofed_peer_requests_and_rate_limits() {
        let clock = Arc::new(TimingClock::new(0, 0));
        clock.set_sender_master(true);

        let authorized_peer = UdpSocket::bind("127.0.0.2:0").expect("bind 127.0.0.2");
        let auth_addr = authorized_peer.local_addr().expect("auth addr");
        authorized_peer
            .set_read_timeout(Some(Duration::from_millis(80)))
            .expect("timeout");

        let spoofed_peer = UdpSocket::bind("127.0.0.1:0").expect("bind 127.0.0.1");
        spoofed_peer
            .set_read_timeout(Some(Duration::from_millis(80)))
            .expect("timeout");

        let mut loop_hdl =
            NtpTimingUdpLoop::bind_and_start(false, Some(auth_addr), Arc::clone(&clock))
                .expect("start ntp udp loop");
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), loop_hdl.local_port());
        let req = NtpTimingPacket::pack_request(7, 0xE800_0010_0000_0000);

        // Spoofed 127.0.0.1 request must be dropped silently
        spoofed_peer.send_to(&req, target).expect("send spoofed");
        let mut rx = [0u8; 64];
        assert!(
            spoofed_peer.recv_from(&mut rx).is_err(),
            "spoofed peer must never receive an 0xD3 reply"
        );
        assert_eq!(loop_hdl.responses_sent(), 0);

        // Flood from authorized 127.0.0.2 must be rate-limited at MAX_NTP_RESPONSES_PER_SEC
        for _ in 0..60 {
            let _ = authorized_peer.send_to(&req, target);
        }
        let mut received = 0usize;
        while let Ok((n, _)) = authorized_peer.recv_from(&mut rx) {
            if NtpTimingPacket::unpack(&rx[..n]).is_ok_and(NtpTimingPacket::is_response) {
                received += 1;
            }
        }
        loop_hdl.stop();
        assert!(received >= 1 && received <= MAX_NTP_RESPONSES_PER_SEC as usize);
        assert!(
            loop_hdl.responses_sent() >= received as u64
                && loop_hdl.responses_sent() <= u64::from(MAX_NTP_RESPONSES_PER_SEC)
        );
    }
}
