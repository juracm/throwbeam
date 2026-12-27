// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Asynchronous Tokio socket driver ([`TokioAirPlay2Client`]), async discovery helpers, and WMM QoS tuning.

use std::collections::VecDeque;
use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio::time::{timeout, timeout_at, Instant};

use crate::airplay2::dmap::{NowPlayingMetadata, PlaybackProgress};
use crate::airplay2::http::HttpByteDecoder;
use crate::airplay2::ntp::ips_match;
use crate::airplay2::AirPlay2Session;
use crate::discovery::{
    build_get_info_request, build_mdns_ptr_query, normalize_direct_ip_addr, open_mdns_udp_socket,
    parse_get_info_http_message, validate_direct_ip_target, DiscoveredDevice, MdnsRecordCache,
    MDNS_MULTICAST_V4, MDNS_PORT, MDNS_RECV_BUF_BYTES, MDNS_RETRANSMIT_DELAY,
    MDNS_RETRANSMIT_MIN_TIMEOUT,
};
use crate::error::CoreError;
use crate::sans_io::{
    ChannelId, OsRng, ProtocolInput, ProtocolOutput, RngSource, SansIoProtocol, SessionEvent,
    TimestampNs,
};

/// Wi-Fi WMM Video (`AC_VI`) DSCP AF41 (`IP_TOS = 0x88`) applied to `VideoTcp`.
pub const WMM_TOS_VIDEO_AC_VI: i32 = 0x88;
/// Wi-Fi WMM Voice (`AC_VO`) DSCP EF (`IP_TOS = 0xB8`) applied to `AudioDataUdp`, `AudioControlUdp`, and `TimingUdp`.
pub const WMM_TOS_VOICE_AC_VO: i32 = 0xB8;
/// Kernel socket send/receive buffer size (`262,144` bytes = `256 KB`) for low-jitter 1080p60 transport.
pub const SOCKET_SNDBUF_BYTES: i32 = 262_144;
/// Linux `TCP_NOTSENT_LOWAT` cap (`131,072` bytes = `128 KB`) bounding unsent kernel TCP queue depth
/// on `VideoTcp` so transient Wi-Fi contention cannot build up 500+ KB of bufferbloat lag.
pub const VIDEO_TCP_NOTSENT_LOWAT_BYTES: i32 = 131_072;
/// Maximum duration (`5 s`) allowed for opening a single TCP connection (`ControlTcp`, `EventTcp`, or `VideoTcp`).
pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Tracks cumulative and per-attempt network handshake time while pausing across interactive PIN
/// input so user typing time never consumes the NTP stall fallback (`3.5 s`) or outer (`15 s`)
/// connecting timeout budgets.
#[derive(Debug, Clone)]
pub struct HandshakeBudget {
    outer_limit: Duration,
    ntp_fallback_limit: Duration,
    total_network_elapsed: Duration,
    attempt_network_elapsed: Duration,
    active_since: Option<Instant>,
}

impl HandshakeBudget {
    /// Creates a paused handshake budget with the given cumulative outer and per-attempt NTP
    /// stall fallback limits.
    pub fn new(outer_limit: Duration, ntp_fallback_limit: Duration) -> Self {
        Self {
            outer_limit,
            ntp_fallback_limit,
            total_network_elapsed: Duration::ZERO,
            attempt_network_elapsed: Duration::ZERO,
            active_since: None,
        }
    }

    /// Starts or resumes charging elapsed network time from `now`.
    pub fn resume_network(&mut self, now: Instant) {
        if self.active_since.is_none() {
            self.active_since = Some(now);
        }
    }

    /// Pauses charging elapsed network time at `now` while waiting for interactive user PIN input.
    pub fn pause_for_pin(&mut self, now: Instant) {
        if let Some(started) = self.active_since.take() {
            let delta = now.saturating_duration_since(started);
            self.total_network_elapsed = self.total_network_elapsed.saturating_add(delta);
            self.attempt_network_elapsed = self.attempt_network_elapsed.saturating_add(delta);
        }
    }

    /// Resets the per-attempt timer at `now` (for example, before a `PtpOnly` retry) while
    /// preserving cumulative outer network time already spent.
    pub fn reset_attempt(&mut self, now: Instant) {
        if let Some(started) = self.active_since {
            let delta = now.saturating_duration_since(started);
            self.total_network_elapsed = self.total_network_elapsed.saturating_add(delta);
            self.active_since = Some(now);
        }
        self.attempt_network_elapsed = Duration::ZERO;
    }

    /// Cumulative network time charged across all attempts up to `now`.
    pub fn total_elapsed(&self, now: Instant) -> Duration {
        let live = self
            .active_since
            .map_or(Duration::ZERO, |s| now.saturating_duration_since(s));
        self.total_network_elapsed.saturating_add(live)
    }

    /// Network time charged to the current attempt up to `now`.
    pub fn attempt_elapsed(&self, now: Instant) -> Duration {
        let live = self
            .active_since
            .map_or(Duration::ZERO, |s| now.saturating_duration_since(s));
        self.attempt_network_elapsed.saturating_add(live)
    }

    /// Remaining cumulative outer connecting budget at `now`.
    pub fn remaining_outer(&self, now: Instant) -> Duration {
        self.outer_limit.saturating_sub(self.total_elapsed(now))
    }

    /// Remaining per-attempt NTP stall fallback budget at `now`.
    pub fn remaining_ntp_fallback(&self, now: Instant) -> Duration {
        self.ntp_fallback_limit
            .saturating_sub(self.attempt_elapsed(now))
    }

    /// Absolute Tokio [`Instant`] deadline for the cumulative outer connecting budget.
    pub fn outer_deadline(&self, now: Instant) -> Instant {
        now + self.remaining_outer(now)
    }

    /// Returns `(step_deadline, is_ntp_fallback_deadline)` selecting whichever deadline fires first.
    pub fn next_deadline(&self, now: Instant, watch_ntp_fallback: bool) -> (Instant, bool) {
        let rem_outer = self.remaining_outer(now);
        if watch_ntp_fallback {
            let rem_ntp = self.remaining_ntp_fallback(now);
            if rem_ntp < rem_outer {
                return (now + rem_ntp, true);
            }
        }
        (now + rem_outer, false)
    }
}

/// Issues a bounded best-effort Dual `TEARDOWN` on an active [`TokioAirPlay2Client`] session and
/// drives I/O until [`SessionEvent::Torndown`], session closure, error, or `teardown_timeout`.
pub async fn best_effort_teardown<R: RngSource>(
    client: &mut TokioAirPlay2Client<AirPlay2Session, R>,
    teardown_timeout: Duration,
) {
    if client.protocol().is_closed() || teardown_timeout.is_zero() {
        return;
    }
    let deadline = Instant::now() + teardown_timeout;
    if matches!(
        timeout_at(deadline, client.request_teardown()).await,
        Ok(Ok(_))
    ) {
        while !client.protocol().is_closed() && Instant::now() < deadline {
            match timeout_at(deadline, client.step()).await {
                Ok(Ok(evs)) => {
                    if evs.iter().any(|e| matches!(e, SessionEvent::Torndown)) {
                        break;
                    }
                }
                _ => break,
            }
        }
    }
}

/// Synchronously consumes at most one stored `Notify::notify_one()` permit if already pending,
/// allowing ring-buffer consumers to clear stale permits right before draining a ring without
/// racing concurrent producer `notify_one()` calls.
#[inline]
pub fn consume_notify_permit(notify: &tokio::sync::Notify) {
    let fut = notify.notified();
    let mut pinned = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let _ = std::future::Future::poll(pinned.as_mut(), &mut cx);
}

/// Enables TCP keepalive (`SO_KEEPALIVE = 1`, plus `TCP_KEEPIDLE = 15`, `TCP_KEEPINTVL = 5`,
/// `TCP_KEEPCNT = 3` on Linux) on a raw Unix TCP socket file descriptor.
///
/// # Safety
///
/// `fd` must be a valid, currently open TCP socket file descriptor that remains open for the
/// duration of this call.
#[cfg(unix)]
#[inline]
unsafe fn enable_tcp_keepalive_fd(fd: libc::c_int) {
    let keepalive: libc::c_int = 1;
    // SAFETY: Caller guarantees `fd` is a valid open TCP socket descriptor for the duration of
    // this call; every `setsockopt` option pointer refers to a stack-allocated `libc::c_int`
    // paired with its exact `size_of::<libc::c_int>()` byte length.
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&keepalive as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            let keepidle: libc::c_int = 15;
            let keepintvl: libc::c_int = 5;
            let keepcnt: libc::c_int = 3;
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                (&keepidle as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                (&keepintvl as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                (&keepcnt as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Applies WMM Video QoS (`IP_TOS = 0x88`), `TCP_NODELAY = 1`, `SO_KEEPALIVE = 1`, `SO_SNDBUF = 262144`,
/// `TCP_NOTSENT_LOWAT = 131072`, and `TCP_QUICKACK = 1` (on Linux) to a `tokio::net::TcpStream` (`VideoTcp`).
pub fn configure_tokio_video_qos_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let tos: libc::c_int = WMM_TOS_VIDEO_AC_VI;
        let sndbuf: libc::c_int = SOCKET_SNDBUF_BYTES;
        let is_v6 = stream.local_addr().is_ok_and(|a| a.is_ipv6());
        // SAFETY: `fd` is borrowed from live `stream` (`&TcpStream`), satisfying
        // `enable_tcp_keepalive_fd`'s open-TCP-socket precondition; all `setsockopt` option
        // pointers (`tos`, `sndbuf`, `lowat`) reference stack-allocated `libc::c_int` values
        // with exact length `size_of::<libc::c_int>()`.
        unsafe {
            if is_v6 {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    (&tos as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_TOS,
                    (&tos as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&sndbuf as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            enable_tcp_keepalive_fd(fd);
            #[cfg(target_os = "linux")]
            {
                let lowat: libc::c_int = VIDEO_TCP_NOTSENT_LOWAT_BYTES;
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_NOTSENT_LOWAT,
                    (&lowat as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        rearm_linux_quickack(stream);
    }
}

/// Applies WMM Voice/Signaling QoS (`IP_TOS = 0xB8`, DSCP EF -> Wi-Fi WMM `AC_VO` queue),
/// `TCP_NODELAY = 1`, `SO_KEEPALIVE = 1`, and `TCP_QUICKACK = 1` (on Linux) to a control/event
/// `tokio::net::TcpStream` so periodic 2-second `POST /feedback` clock-discipline probes are never
/// queued behind bulk `AC_BE` browser HLS/DASH video downloads on Wi-Fi.
pub fn configure_tokio_control_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let tos: libc::c_int = WMM_TOS_VOICE_AC_VO;
        let is_v6 = stream.local_addr().is_ok_and(|a| a.is_ipv6());
        // SAFETY: `fd` is borrowed from live `stream` (`&TcpStream`), satisfying
        // `enable_tcp_keepalive_fd`'s open-TCP-socket precondition; `&tos` points to a
        // stack-allocated `libc::c_int` with exact length `size_of::<libc::c_int>()`.
        unsafe {
            if is_v6 {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    (&tos as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_TOS,
                    (&tos as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            enable_tcp_keepalive_fd(fd);
        }
    }
    rearm_linux_quickack(stream);
}

#[inline]
fn rearm_linux_quickack(stream: &TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let quickack: libc::c_int = 1;
        // SAFETY: `fd` is borrowed from live `stream` (`&TcpStream`), and `&quickack` points to a
        // stack-allocated `libc::c_int` with exact length `size_of::<libc::c_int>()`.
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&quickack as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
    }
}

/// Applies WMM Voice QoS (`IP_TOS = 0xB8`, DSCP EF = 46 -> Wi-Fi WMM `AC_VO` queue) and
/// `SO_SNDBUF = 262144` / `SO_RCVBUF = 262144` to a `tokio::net::UdpSocket`.
pub fn configure_tokio_voice_qos_udp(socket: &UdpSocket) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        let tos: libc::c_int = WMM_TOS_VOICE_AC_VO;
        let buf_sz: libc::c_int = SOCKET_SNDBUF_BYTES;
        let is_v6 = socket.local_addr().is_ok_and(|a| a.is_ipv6());
        // SAFETY: `fd` is borrowed from live `socket` (`&UdpSocket`), and `&tos` / `&buf_sz`
        // point to stack-allocated `libc::c_int` values with exact `size_of::<libc::c_int>()`.
        unsafe {
            if is_v6 {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    (&tos as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            } else {
                let _ = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_TOS,
                    (&tos as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&buf_sz as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&buf_sz as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
    }
}

/// Asynchronous Tokio driver for any [`SansIoProtocol`] state machine (such as `AirPlay2Session`).
///
/// Bridges pure `sans-I/O` [`ProtocolInput`] / [`ProtocolOutput`] transitions over
/// `tokio::net::{TcpStream, UdpSocket}` and `tokio::time::sleep_until`, applying WMM QoS socket
/// tuning (`IP_TOS = 0x88` on `VideoTcp`, `IP_TOS = 0xB8` on `AudioDataUdp` / `AudioControlUdp`,
/// `TCP_NODELAY = 1`, `TCP_QUICKACK = 1` on Linux, `SO_SNDBUF = 262144`).
pub struct TokioAirPlay2Client<P, R = OsRng> {
    target_ip: IpAddr,
    protocol: P,
    rng: R,
    epoch: Instant,
    control_tcp: Option<TcpStream>,
    event_tcp: Option<TcpStream>,
    video_tcp: Option<TcpStream>,
    audio_data_udp: Option<UdpSocket>,
    audio_control_udp: Option<UdpSocket>,
    timing_udp: Option<UdpSocket>,
    last_audio_ctrl_peer: Option<SocketAddr>,
    last_timing_peer: Option<SocketAddr>,
    pending_events: VecDeque<SessionEvent>,
    peeked_output: Option<ProtocolOutput>,
    pending_video_tx: VecDeque<Vec<u8>>,
    pending_video_off: usize,
    rx_ctrl_buf: Box<[u8; 4096]>,
    rx_event_buf: Box<[u8; 4096]>,
    rx_video_buf: [u8; 64],
    rx_udp_buf: Box<[u8; 2048]>,
    rx_timing_udp_buf: Box<[u8; 512]>,
}

impl<P: SansIoProtocol> TokioAirPlay2Client<P, OsRng> {
    /// Creates a new `TokioAirPlay2Client` backed by [`OsRng`].
    pub fn new(target_ip: IpAddr, protocol: P) -> Self {
        Self::with_rng(target_ip, protocol, OsRng)
    }
}

/// Result of a cancel-safe [`TokioAirPlay2Client::step_with_notifiers`] wakeup.
#[derive(Debug)]
pub enum ClientStepWake {
    /// Protocol state advanced due to socket I/O or timer deadline, emitting these events.
    Events(Vec<SessionEvent>),
    /// External audio producer signaled new PCM frames ready in the lock-free ring buffer.
    AudioNotified,
    /// External video producer signaled new AVCC frames ready in the lock-free ring buffer.
    VideoNotified,
    /// Optional external deadline elapsed.
    ExternalDeadline,
}

impl<P: SansIoProtocol, R: RngSource> TokioAirPlay2Client<P, R> {
    /// Creates a new `TokioAirPlay2Client` with an explicit [`RngSource`].
    pub fn with_rng(target_ip: IpAddr, protocol: P, rng: R) -> Self {
        Self::with_rng_and_epoch(target_ip, protocol, rng, Instant::now())
    }

    /// Creates a new `TokioAirPlay2Client` anchored to an explicit monotonic [`Instant`] epoch
    /// so external capture pipelines share the exact same `CLOCK_MONOTONIC` base.
    pub fn with_rng_and_epoch(target_ip: IpAddr, protocol: P, rng: R, epoch: Instant) -> Self {
        Self {
            target_ip,
            protocol,
            rng,
            epoch,
            control_tcp: None,
            event_tcp: None,
            video_tcp: None,
            audio_data_udp: None,
            audio_control_udp: None,
            timing_udp: None,
            last_audio_ctrl_peer: None,
            last_timing_peer: None,
            pending_events: VecDeque::new(),
            peeked_output: None,
            pending_video_tx: VecDeque::new(),
            pending_video_off: 0,
            rx_ctrl_buf: Box::new([0u8; 4096]),
            rx_event_buf: Box::new([0u8; 4096]),
            rx_video_buf: [0u8; 64],
            rx_udp_buf: Box::new([0u8; 2048]),
            rx_timing_udp_buf: Box::new([0u8; 512]),
        }
    }

    /// Returns the monotonic [`Instant`] epoch used by [`Self::now_ns`].
    pub fn epoch(&self) -> Instant {
        self.epoch
    }

    /// Returns the target receiver IP address.
    pub fn target_ip(&self) -> IpAddr {
        self.target_ip
    }

    /// Returns a shared reference to the underlying `sans-I/O` protocol state machine.
    pub fn protocol(&self) -> &P {
        &self.protocol
    }

    /// Returns a mutable reference to the underlying `sans-I/O` protocol state machine.
    pub fn protocol_mut(&mut self) -> &mut P {
        &mut self.protocol
    }

    /// Returns the monotonic elapsed timestamp in nanoseconds since client creation.
    pub fn now_ns(&self) -> TimestampNs {
        self.epoch.elapsed().as_nanos() as u64
    }

    /// Pops the oldest buffered [`SessionEvent`], if any.
    pub fn pop_event(&mut self) -> Option<SessionEvent> {
        self.pending_events.pop_front()
    }

    /// Returns `true` while non-blocking `VideoTcp` bytes remain queued awaiting kernel socket
    /// `EPOLLOUT` readiness (allowing callers to keep pumping `AudioDataUdp` and `AudioControlUdp`
    /// with zero head-of-line blocking during Wi-Fi TCP send-window / retransmission stalls).
    #[inline]
    pub fn has_pending_video_tx(&self) -> bool {
        !self.pending_video_tx.is_empty()
    }

    /// Ensures the primary `ControlTcp` channel is connected to `port` (if not already connected
    /// via a queued [`ProtocolOutput::ConnectTcp`]) and flushes all initial handshake outputs.
    pub async fn connect_control(&mut self, port: u16) -> Result<Vec<SessionEvent>, CoreError> {
        let mut events = self.flush_outputs().await?;
        if self.control_tcp.is_none() {
            self.open_tcp_channel(ChannelId::ControlTcp, port).await?;
            let more = self.flush_outputs().await?;
            events.extend(more);
        }
        Ok(events)
    }

    /// Feeds a [`ProtocolInput`] into the `sans-I/O` state machine and executes all resulting
    /// [`ProtocolOutput`] I/O commands.
    pub async fn handle_input(
        &mut self,
        input: ProtocolInput<'_>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let now = self.now_ns();
        self.protocol.handle_input(now, input, &mut self.rng)?;
        self.flush_outputs().await
    }

    /// Supplies a 4-digit interactive pairing PIN after [`SessionEvent::PinRequired`].
    pub async fn supply_pin(
        &mut self,
        pin: impl Into<String>,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        self.handle_input(ProtocolInput::UserPin(pin.into())).await
    }

    /// Enqueues an encoded H.264 video frame (`avcC` or Annex-B) for `streamType = 110` transmission.
    pub async fn send_video_frame(
        &mut self,
        payload: &[u8],
        is_keyframe: bool,
        pts_ns: u64,
        width: u32,
        height: u32,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        self.handle_input(ProtocolInput::EnqueueVideoFrame {
            payload,
            is_keyframe,
            pts_ns,
            width,
            height,
        })
        .await
    }

    /// Enqueues an audio frame (`1408B` PCM S16LE or pre-encoded ALAC) for `streamType = 96` transmission.
    pub async fn send_audio_frame(
        &mut self,
        payload: &[u8],
        is_pcm_s16le: bool,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        self.handle_input(ProtocolInput::EnqueueAudioFrame {
            payload,
            is_pcm_s16le,
        })
        .await
    }

    /// Initiates graceful Dual `TEARDOWN`.
    pub async fn request_teardown(&mut self) -> Result<Vec<SessionEvent>, CoreError> {
        self.handle_input(ProtocolInput::RequestTeardown).await
    }

    #[inline]
    fn next_protocol_output(&mut self) -> Option<ProtocolOutput> {
        self.peeked_output
            .take()
            .or_else(|| self.protocol.poll_output())
    }

    /// Drains and executes all pending [`ProtocolOutput`] actions from the `sans-I/O` state machine.
    ///
    /// Consecutive `SendTcp` outputs targeting the same TCP channel (e.g. `CodecData` + `IDR`) are
    /// coalesced into a single vectored `writev` syscall so `TCP_NODELAY` never splits related
    /// framing headers and payloads across extra Wi-Fi airtime bursts.
    ///
    /// Events previously parked by [`TokioAirPlay2Client::drive_until_event`] are NOT re-emitted here;
    /// retrieve them via [`TokioAirPlay2Client::pop_event`].
    pub async fn flush_outputs(&mut self) -> Result<Vec<SessionEvent>, CoreError> {
        self.flush_outputs_inner(false).await
    }

    /// Real-time streaming variant of [`TokioAirPlay2Client::flush_outputs`] that drains
    /// `AudioDataUdp`, `AudioControlUdp`, `ControlTcp`, and `EventTcp` immediately while submitting
    /// `VideoTcp` payloads via non-blocking `try_write_vectored` (staging any unsent remainder for
    /// `EPOLLOUT` completion inside [`TokioAirPlay2Client::step_with_notifiers`]) so `VideoTcp`
    /// congestion or Wi-Fi TCP retransmissions can NEVER head-of-line block `44.1 kHz` ALAC audio
    /// or `0xD7` PTP `TimeAnnounce` packets.
    pub async fn flush_outputs_realtime(&mut self) -> Result<Vec<SessionEvent>, CoreError> {
        self.flush_outputs_inner(true).await
    }

    async fn flush_outputs_inner(
        &mut self,
        nonblocking_video: bool,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let mut emitted = Vec::new();

        while let Some(output) = self.next_protocol_output() {
            match output {
                ProtocolOutput::ConnectTcp { channel, port } => {
                    if channel == ChannelId::VideoTcp {
                        self.pending_video_tx.clear();
                        self.pending_video_off = 0;
                    }
                    self.open_tcp_channel(channel, port).await?;
                }
                ProtocolOutput::BindUdp { channel } => {
                    let socket = self.bind_qos_udp_socket().await?;
                    let local_port = socket.local_addr()?.port();
                    match channel {
                        ChannelId::AudioDataUdp => {
                            self.audio_data_udp = Some(socket);
                        }
                        ChannelId::AudioControlUdp => {
                            self.audio_control_udp = Some(socket);
                        }
                        ChannelId::TimingUdp => {
                            self.timing_udp = Some(socket);
                        }
                        _ => {
                            return Err(CoreError::InvalidArgument(format!(
                                "BindUdp requested for non-UDP channel {channel:?}"
                            )));
                        }
                    }
                    let now = self.now_ns();
                    self.protocol.handle_input(
                        now,
                        ProtocolInput::UdpBound {
                            channel,
                            local_port,
                        },
                        &mut self.rng,
                    )?;
                }
                ProtocolOutput::SendTcp { channel, bytes } => {
                    if channel == ChannelId::VideoTcp && nonblocking_video {
                        self.pending_video_tx.push_back(bytes);
                        while self.pending_video_tx.len() < 16 {
                            match self.protocol.poll_output() {
                                Some(ProtocolOutput::SendTcp {
                                    channel: ChannelId::VideoTcp,
                                    bytes: bytes_n,
                                }) => {
                                    self.pending_video_tx.push_back(bytes_n);
                                }
                                other => {
                                    self.peeked_output = other;
                                    break;
                                }
                            }
                        }
                        self.try_drain_pending_video()?;
                        continue;
                    }

                    if channel == ChannelId::VideoTcp && !self.pending_video_tx.is_empty() {
                        self.drain_pending_video_blocking().await?;
                    }

                    match self.protocol.poll_output() {
                        Some(ProtocolOutput::SendTcp {
                            channel: ch2,
                            bytes: bytes2,
                        }) if ch2 == channel => {
                            let mut batch = Vec::with_capacity(4);
                            batch.push(bytes);
                            batch.push(bytes2);
                            while batch.len() < 8 {
                                match self.protocol.poll_output() {
                                    Some(ProtocolOutput::SendTcp {
                                        channel: ch_n,
                                        bytes: bytes_n,
                                    }) if ch_n == channel => {
                                        batch.push(bytes_n);
                                    }
                                    other => {
                                        self.peeked_output = other;
                                        break;
                                    }
                                }
                            }
                            self.send_tcp_vectored(channel, &batch).await?;
                        }
                        other => {
                            self.peeked_output = other;
                            self.send_tcp_bytes(channel, &bytes).await?;
                        }
                    }
                }
                ProtocolOutput::SendUdp {
                    channel,
                    port,
                    bytes,
                } => {
                    self.send_udp_bytes(channel, port, &bytes).await?;
                }
                ProtocolOutput::CloseChannel { channel } => {
                    self.close_channel(channel);
                }
                ProtocolOutput::Event(ev) => {
                    emitted.push(ev);
                }
            }
        }

        Ok(emitted)
    }

    /// Waits for the next network I/O readiness event or protocol timer deadline (`poll_timeout()`),
    /// advances the `sans-I/O` state machine, and flushes all outbound packets.
    pub async fn step(&mut self) -> Result<Vec<SessionEvent>, CoreError> {
        let initial_events = self.flush_outputs().await?;
        if !initial_events.is_empty() {
            return Ok(initial_events);
        }

        let now = self.now_ns();
        let next_deadline = self.protocol.poll_timeout();
        if let Some(deadline_ns) = next_deadline {
            if now >= deadline_ns {
                self.protocol.handle_timeout(now, &mut self.rng)?;
                return self.flush_outputs().await;
            }
        }

        enum StepWake {
            Timeout,
            ControlRead(std::io::Result<usize>),
            EventRead(std::io::Result<usize>),
            VideoRead(std::io::Result<usize>),
            TimingUdpRecv(std::io::Result<(usize, SocketAddr)>),
            AudioControlUdpRecv(std::io::Result<(usize, SocketAddr)>),
        }

        let wake = {
            let Self {
                control_tcp,
                event_tcp,
                video_tcp,
                audio_control_udp,
                timing_udp,
                epoch,
                rx_ctrl_buf,
                rx_event_buf,
                rx_video_buf,
                rx_udp_buf,
                rx_timing_udp_buf,
                ..
            } = self;

            tokio::select! {
                biased;
                res = recv_opt_udp(timing_udp, &mut rx_timing_udp_buf[..]) => StepWake::TimingUdpRecv(res),
                res = recv_opt_udp(audio_control_udp, &mut rx_udp_buf[..]) => StepWake::AudioControlUdpRecv(res),
                res = read_opt_tcp(control_tcp, &mut rx_ctrl_buf[..]) => StepWake::ControlRead(res),
                res = read_opt_tcp(event_tcp, &mut rx_event_buf[..]) => StepWake::EventRead(res),
                res = read_opt_tcp(video_tcp, &mut rx_video_buf[..]) => StepWake::VideoRead(res),
                _ = sleep_opt_deadline(*epoch, next_deadline) => StepWake::Timeout,
            }
        };

        let wake_ns = self.now_ns();
        match wake {
            StepWake::Timeout => {
                self.protocol.handle_timeout(wake_ns, &mut self.rng)?;
            }
            StepWake::ControlRead(Ok(0)) => {
                self.control_tcp = None;
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::ControlTcp,
                    },
                    &mut self.rng,
                )?;
            }
            StepWake::ControlRead(Ok(n)) => {
                if let Some(s) = self.control_tcp.as_ref() {
                    rearm_linux_quickack(s);
                }
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &self.rx_ctrl_buf[..n],
                    },
                    &mut self.rng,
                )?;
            }
            StepWake::ControlRead(Err(e)) => {
                return Err(CoreError::from(e));
            }
            StepWake::EventRead(Ok(0)) | StepWake::EventRead(Err(_)) => {
                self.event_tcp = None;
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::EventTcp,
                    },
                    &mut self.rng,
                )?;
            }
            StepWake::EventRead(Ok(n)) => {
                if let Some(s) = self.event_tcp.as_ref() {
                    rearm_linux_quickack(s);
                }
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::EventTcp,
                        data: &self.rx_event_buf[..n],
                    },
                    &mut self.rng,
                )?;
            }
            StepWake::VideoRead(Ok(0)) | StepWake::VideoRead(Err(_)) => {
                self.video_tcp = None;
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::VideoTcp,
                    },
                    &mut self.rng,
                )?;
            }
            StepWake::VideoRead(Ok(n)) => {
                if let Some(s) = self.video_tcp.as_ref() {
                    rearm_linux_quickack(s);
                }
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::VideoTcp,
                        data: &self.rx_video_buf[..n],
                    },
                    &mut self.rng,
                )?;
            }
            StepWake::TimingUdpRecv(Ok((n, src))) => {
                if ips_match(src.ip(), self.target_ip) {
                    self.last_timing_peer = Some(src);
                    self.protocol.handle_input(
                        wake_ns,
                        ProtocolInput::UdpDatagram {
                            channel: ChannelId::TimingUdp,
                            src_port: src.port(),
                            data: &self.rx_timing_udp_buf[..n],
                        },
                        &mut self.rng,
                    )?;
                }
            }
            StepWake::TimingUdpRecv(Err(_)) => {}
            StepWake::AudioControlUdpRecv(Ok((n, src))) => {
                if ips_match(src.ip(), self.target_ip) {
                    self.last_audio_ctrl_peer = Some(src);
                    self.protocol.handle_input(
                        wake_ns,
                        ProtocolInput::UdpDatagram {
                            channel: ChannelId::AudioControlUdp,
                            src_port: src.port(),
                            data: &self.rx_udp_buf[..n],
                        },
                        &mut self.rng,
                    )?;
                }
            }
            StepWake::AudioControlUdpRecv(Err(_)) => {}
        }

        self.flush_outputs().await
    }

    /// Cancel-safe single-owner event-loop step coordinating protocol timers, TCP/UDP sockets,
    /// lock-free audio/video ring-buffer notifiers, and an optional external deadline without ever
    /// cancelling an in-flight outbound TCP/UDP write in `flush_outputs()`.
    pub async fn step_with_notifiers(
        &mut self,
        audio_notify: &tokio::sync::Notify,
        video_notify: &tokio::sync::Notify,
        external_deadline: Option<Instant>,
    ) -> Result<ClientStepWake, CoreError> {
        if !self.pending_video_tx.is_empty() {
            self.try_drain_pending_video()?;
            if self.pending_video_tx.is_empty() {
                return Ok(ClientStepWake::Events(self.flush_outputs_realtime().await?));
            }
        }
        let initial_events = self.flush_outputs_realtime().await?;
        if !initial_events.is_empty() {
            return Ok(ClientStepWake::Events(initial_events));
        }

        let now_inst = Instant::now();
        let now = now_inst.saturating_duration_since(self.epoch).as_nanos() as u64;
        let next_deadline = self.protocol.poll_timeout();
        if let Some(deadline_ns) = next_deadline {
            if now >= deadline_ns {
                self.protocol.handle_timeout(now, &mut self.rng)?;
                return Ok(ClientStepWake::Events(self.flush_outputs_realtime().await?));
            }
        }
        if let Some(ext) = external_deadline {
            if now_inst >= ext {
                return Ok(ClientStepWake::ExternalDeadline);
            }
        }

        // Coalesce protocol and external deadlines into a single `tokio::time::Sleep` entry
        // polled last in `biased;` so ready socket I/O or audio/video `Notify` permits never
        // allocate or touch Tokio's timer wheel.
        let proto_deadline_inst = next_deadline.map(|ns| self.epoch + Duration::from_nanos(ns));
        let (earliest_deadline, earliest_is_proto) = match (proto_deadline_inst, external_deadline)
        {
            (Some(p), Some(e)) => {
                if p <= e {
                    (Some(p), true)
                } else {
                    (Some(e), false)
                }
            }
            (Some(p), None) => (Some(p), true),
            (None, Some(e)) => (Some(e), false),
            (None, None) => (None, false),
        };

        let has_pending_video = !self.pending_video_tx.is_empty();

        enum InnerWake {
            Deadline,
            AudioNotified,
            VideoWritable,
            VideoNotified,
            ControlRead(std::io::Result<usize>),
            EventRead(std::io::Result<usize>),
            VideoReadable(std::io::Result<()>),
            TimingUdpRecv(std::io::Result<(usize, SocketAddr)>),
            AudioControlUdpRecv(std::io::Result<(usize, SocketAddr)>),
        }

        let wake = {
            let Self {
                control_tcp,
                event_tcp,
                video_tcp,
                audio_control_udp,
                timing_udp,
                rx_ctrl_buf,
                rx_event_buf,
                rx_udp_buf,
                rx_timing_udp_buf,
                ..
            } = self;

            tokio::select! {
                biased;
                res = recv_opt_udp(timing_udp, &mut rx_timing_udp_buf[..]) => InnerWake::TimingUdpRecv(res),
                res = recv_opt_udp(audio_control_udp, &mut rx_udp_buf[..]) => InnerWake::AudioControlUdpRecv(res),
                res = read_opt_tcp(control_tcp, &mut rx_ctrl_buf[..]) => InnerWake::ControlRead(res),
                res = read_opt_tcp(event_tcp, &mut rx_event_buf[..]) => InnerWake::EventRead(res),
                res = readable_opt_tcp(video_tcp) => InnerWake::VideoReadable(res),
                _ = audio_notify.notified() => InnerWake::AudioNotified,
                _ = writable_opt_tcp(video_tcp, has_pending_video) => InnerWake::VideoWritable,
                _ = notify_opt(video_notify, !has_pending_video) => InnerWake::VideoNotified,
                _ = sleep_opt_instant(earliest_deadline) => InnerWake::Deadline,
            }
        };

        match wake {
            InnerWake::AudioNotified => return Ok(ClientStepWake::AudioNotified),
            InnerWake::VideoNotified => return Ok(ClientStepWake::VideoNotified),
            InnerWake::VideoWritable => {
                self.try_drain_pending_video()?;
                return Ok(ClientStepWake::Events(self.flush_outputs_realtime().await?));
            }
            InnerWake::Deadline if !earliest_is_proto => {
                return Ok(ClientStepWake::ExternalDeadline);
            }
            _ => {}
        }

        let wake_ns = self.now_ns();
        match wake {
            InnerWake::Deadline => {
                self.protocol.handle_timeout(wake_ns, &mut self.rng)?;
            }
            InnerWake::AudioNotified | InnerWake::VideoNotified | InnerWake::VideoWritable => {
                unreachable!()
            }
            InnerWake::ControlRead(Ok(0)) => {
                self.control_tcp = None;
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::ControlTcp,
                    },
                    &mut self.rng,
                )?;
            }
            InnerWake::ControlRead(Ok(n)) => {
                if let Some(s) = self.control_tcp.as_ref() {
                    rearm_linux_quickack(s);
                }
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::ControlTcp,
                        data: &self.rx_ctrl_buf[..n],
                    },
                    &mut self.rng,
                )?;
            }
            InnerWake::ControlRead(Err(e)) => {
                return Err(CoreError::from(e));
            }
            InnerWake::EventRead(Ok(0)) | InnerWake::EventRead(Err(_)) => {
                self.event_tcp = None;
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::EventTcp,
                    },
                    &mut self.rng,
                )?;
            }
            InnerWake::EventRead(Ok(n)) => {
                if let Some(s) = self.event_tcp.as_ref() {
                    rearm_linux_quickack(s);
                }
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpBytes {
                        channel: ChannelId::EventTcp,
                        data: &self.rx_event_buf[..n],
                    },
                    &mut self.rng,
                )?;
            }
            InnerWake::VideoReadable(Err(_)) => {
                self.close_channel(ChannelId::VideoTcp);
                self.protocol.handle_input(
                    wake_ns,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::VideoTcp,
                    },
                    &mut self.rng,
                )?;
            }
            InnerWake::VideoReadable(Ok(())) => {
                let read_res = self
                    .video_tcp
                    .as_ref()
                    .map(|s| s.try_read(&mut self.rx_video_buf[..]));
                match read_res {
                    Some(Ok(0)) => {
                        self.close_channel(ChannelId::VideoTcp);
                        self.protocol.handle_input(
                            wake_ns,
                            ProtocolInput::TcpClosed {
                                channel: ChannelId::VideoTcp,
                            },
                            &mut self.rng,
                        )?;
                    }
                    Some(Ok(n)) => {
                        if let Some(s) = self.video_tcp.as_ref() {
                            rearm_linux_quickack(s);
                        }
                        self.protocol.handle_input(
                            wake_ns,
                            ProtocolInput::TcpBytes {
                                channel: ChannelId::VideoTcp,
                                data: &self.rx_video_buf[..n],
                            },
                            &mut self.rng,
                        )?;
                    }
                    Some(Err(ref e)) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Some(Err(_)) => {
                        self.close_channel(ChannelId::VideoTcp);
                        self.protocol.handle_input(
                            wake_ns,
                            ProtocolInput::TcpClosed {
                                channel: ChannelId::VideoTcp,
                            },
                            &mut self.rng,
                        )?;
                    }
                    None => {}
                }
            }
            InnerWake::TimingUdpRecv(Ok((n, src))) => {
                if ips_match(src.ip(), self.target_ip) {
                    self.last_timing_peer = Some(src);
                    self.protocol.handle_input(
                        wake_ns,
                        ProtocolInput::UdpDatagram {
                            channel: ChannelId::TimingUdp,
                            src_port: src.port(),
                            data: &self.rx_timing_udp_buf[..n],
                        },
                        &mut self.rng,
                    )?;
                }
            }
            InnerWake::TimingUdpRecv(Err(_)) => {}
            InnerWake::AudioControlUdpRecv(Ok((n, src))) => {
                if ips_match(src.ip(), self.target_ip) {
                    self.last_audio_ctrl_peer = Some(src);
                    self.protocol.handle_input(
                        wake_ns,
                        ProtocolInput::UdpDatagram {
                            channel: ChannelId::AudioControlUdp,
                            src_port: src.port(),
                            data: &self.rx_udp_buf[..n],
                        },
                        &mut self.rng,
                    )?;
                }
            }
            InnerWake::AudioControlUdpRecv(Err(_)) => {}
        }

        Ok(ClientStepWake::Events(self.flush_outputs_realtime().await?))
    }

    /// Drives the protocol state machine until an event matching `predicate` is emitted.
    ///
    /// Any non-matching events encountered along the way remain queued in `pending_events`
    /// and can be retrieved via [`TokioAirPlay2Client::pop_event`].
    pub async fn drive_until_event<F>(
        &mut self,
        mut predicate: F,
    ) -> Result<SessionEvent, CoreError>
    where
        F: FnMut(&SessionEvent) -> bool,
    {
        loop {
            let events = self.step().await?;
            let mut matched: Option<SessionEvent> = None;
            for ev in events {
                if matched.is_none() && predicate(&ev) {
                    matched = Some(ev);
                } else {
                    self.pending_events.push_back(ev);
                }
            }
            if let Some(found) = matched {
                return Ok(found);
            }
        }
    }

    /// Drives the session until [`SessionEvent::StreamingReady`] (or [`SessionEvent::PinRequired`]) is emitted.
    pub async fn drive_until_streaming_ready(&mut self) -> Result<SessionEvent, CoreError> {
        self.drive_until_event(|ev| {
            matches!(
                ev,
                SessionEvent::StreamingReady { .. } | SessionEvent::PinRequired
            )
        })
        .await
    }

    async fn open_tcp_channel(&mut self, channel: ChannelId, port: u16) -> Result<(), CoreError> {
        let addr = SocketAddr::new(self.target_ip, port);
        self.open_tcp_channel_with(channel, addr, TCP_CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
    }

    async fn open_tcp_channel_with<F>(
        &mut self,
        channel: ChannelId,
        addr: SocketAddr,
        connect_timeout: Duration,
        connect_fut: F,
    ) -> Result<(), CoreError>
    where
        F: std::future::Future<Output = std::io::Result<TcpStream>>,
    {
        let stream = match timeout(connect_timeout, connect_fut).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                if channel == ChannelId::VideoTcp {
                    let now = self.now_ns();
                    self.protocol.handle_input(
                        now,
                        ProtocolInput::TcpClosed {
                            channel: ChannelId::VideoTcp,
                        },
                        &mut self.rng,
                    )?;
                    return Ok(());
                }
                return Err(CoreError::from(e));
            }
            Err(_) => {
                if channel == ChannelId::VideoTcp {
                    let now = self.now_ns();
                    self.protocol.handle_input(
                        now,
                        ProtocolInput::TcpClosed {
                            channel: ChannelId::VideoTcp,
                        },
                        &mut self.rng,
                    )?;
                    return Ok(());
                }
                return Err(CoreError::Network(format!(
                    "timed out connecting {channel:?} to {addr} after {}s",
                    connect_timeout.as_secs()
                )));
            }
        };

        let local_ip = stream.local_addr().ok().and_then(|a| match a.ip() {
            IpAddr::V4(v4) => Some(v4.octets()),
            IpAddr::V6(_) => None,
        });

        match channel {
            ChannelId::ControlTcp => {
                configure_tokio_control_tcp(&stream);
                self.control_tcp = Some(stream);
            }
            ChannelId::EventTcp => {
                configure_tokio_control_tcp(&stream);
                self.event_tcp = Some(stream);
            }
            ChannelId::VideoTcp => {
                configure_tokio_video_qos_tcp(&stream);
                self.video_tcp = Some(stream);
            }
            _ => {
                return Err(CoreError::InvalidArgument(format!(
                    "ConnectTcp requested for non-TCP channel {channel:?}"
                )));
            }
        }

        let now = self.now_ns();
        self.protocol.handle_input(
            now,
            ProtocolInput::TcpConnected { channel, local_ip },
            &mut self.rng,
        )?;
        Ok(())
    }

    async fn bind_qos_udp_socket(&self) -> Result<UdpSocket, CoreError> {
        let bind_addr = if self.target_ip.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        configure_tokio_voice_qos_udp(&socket);
        Ok(socket)
    }

    async fn send_tcp_bytes(&mut self, channel: ChannelId, bytes: &[u8]) -> Result<(), CoreError> {
        let stream_opt = match channel {
            ChannelId::ControlTcp => &mut self.control_tcp,
            ChannelId::EventTcp => &mut self.event_tcp,
            ChannelId::VideoTcp => &mut self.video_tcp,
            _ => {
                return Err(CoreError::InvalidArgument(format!(
                    "SendTcp requested for non-TCP channel {channel:?}"
                )));
            }
        };

        let Some(stream) = stream_opt.as_mut() else {
            if channel == ChannelId::VideoTcp {
                let now = self.now_ns();
                self.protocol.handle_input(
                    now,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::VideoTcp,
                    },
                    &mut self.rng,
                )?;
                return Ok(());
            }
            return Err(CoreError::Network(format!(
                "TCP channel {channel:?} is not connected"
            )));
        };

        if let Err(e) = stream.write_all(bytes).await {
            if channel == ChannelId::VideoTcp {
                self.video_tcp = None;
                let now = self.now_ns();
                self.protocol.handle_input(
                    now,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::VideoTcp,
                    },
                    &mut self.rng,
                )?;
                return Ok(());
            }
            return Err(CoreError::from(e));
        }

        Ok(())
    }

    async fn send_tcp_vectored(
        &mut self,
        channel: ChannelId,
        buffers: &[Vec<u8>],
    ) -> Result<(), CoreError> {
        let stream_opt = match channel {
            ChannelId::ControlTcp => &mut self.control_tcp,
            ChannelId::EventTcp => &mut self.event_tcp,
            ChannelId::VideoTcp => &mut self.video_tcp,
            _ => {
                return Err(CoreError::InvalidArgument(format!(
                    "SendTcp requested for non-TCP channel {channel:?}"
                )));
            }
        };

        let Some(stream) = stream_opt.as_mut() else {
            if channel == ChannelId::VideoTcp {
                let now = self.now_ns();
                self.protocol.handle_input(
                    now,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::VideoTcp,
                    },
                    &mut self.rng,
                )?;
                return Ok(());
            }
            return Err(CoreError::Network(format!(
                "TCP channel {channel:?} is not connected"
            )));
        };

        if let Err(e) = write_all_vectored_tcp(stream, buffers).await {
            if channel == ChannelId::VideoTcp {
                self.video_tcp = None;
                let now = self.now_ns();
                self.protocol.handle_input(
                    now,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::VideoTcp,
                    },
                    &mut self.rng,
                )?;
                return Ok(());
            }
            return Err(CoreError::from(e));
        }

        Ok(())
    }

    async fn send_udp_bytes(
        &mut self,
        channel: ChannelId,
        port: u16,
        bytes: &[u8],
    ) -> Result<(), CoreError> {
        match channel {
            ChannelId::AudioDataUdp => {
                let dest = SocketAddr::new(self.target_ip, port);
                if self.audio_data_udp.is_none() {
                    self.audio_data_udp = Some(self.bind_qos_udp_socket().await?);
                }
                if let Some(sock) = self.audio_data_udp.as_ref() {
                    sock.send_to(bytes, dest).await?;
                }
                Ok(())
            }
            ChannelId::AudioControlUdp => {
                let dest = self
                    .last_audio_ctrl_peer
                    .filter(|p| {
                        p.port() == port
                            && p.is_ipv6() == self.target_ip.is_ipv6()
                            && ips_match(p.ip(), self.target_ip)
                    })
                    .unwrap_or_else(|| SocketAddr::new(self.target_ip, port));
                if self.audio_control_udp.is_none() {
                    self.audio_control_udp = Some(self.bind_qos_udp_socket().await?);
                }
                if let Some(sock) = self.audio_control_udp.as_ref() {
                    sock.send_to(bytes, dest).await?;
                }
                Ok(())
            }
            ChannelId::TimingUdp => {
                let dest = self
                    .last_timing_peer
                    .filter(|p| {
                        p.port() == port
                            && p.is_ipv6() == self.target_ip.is_ipv6()
                            && ips_match(p.ip(), self.target_ip)
                    })
                    .unwrap_or_else(|| SocketAddr::new(self.target_ip, port));
                if self.timing_udp.is_none() {
                    self.timing_udp = Some(self.bind_qos_udp_socket().await?);
                }
                if let Some(sock) = self.timing_udp.as_ref() {
                    sock.send_to(bytes, dest).await?;
                }
                Ok(())
            }
            _ => Err(CoreError::InvalidArgument(format!(
                "SendUdp requested for non-UDP channel {channel:?}"
            ))),
        }
    }

    fn try_drain_pending_video(&mut self) -> Result<(), CoreError> {
        if self.pending_video_tx.is_empty() {
            self.pending_video_off = 0;
            return Ok(());
        }
        let Some(stream) = self.video_tcp.as_ref() else {
            self.pending_video_tx.clear();
            self.pending_video_off = 0;
            let now = self.now_ns();
            self.protocol.handle_input(
                now,
                ProtocolInput::TcpClosed {
                    channel: ChannelId::VideoTcp,
                },
                &mut self.rng,
            )?;
            return Ok(());
        };

        while !self.pending_video_tx.is_empty() {
            if let Some(front) = self.pending_video_tx.front() {
                if self.pending_video_off >= front.len() {
                    self.pending_video_tx.pop_front();
                    self.pending_video_off = 0;
                    continue;
                }
            }

            let write_res = {
                let mut slices = [IoSlice::new(&[]); 8];
                let mut count = 0usize;
                for (i, buf) in self.pending_video_tx.iter().take(8).enumerate() {
                    let slice = if i == 0 {
                        &buf[self.pending_video_off..]
                    } else {
                        buf.as_slice()
                    };
                    if !slice.is_empty() {
                        slices[count] = IoSlice::new(slice);
                        count += 1;
                    }
                }
                if count == 0 {
                    self.pending_video_tx.clear();
                    self.pending_video_off = 0;
                    return Ok(());
                }
                stream.try_write_vectored(&slices[..count])
            };

            match write_res {
                Ok(0) => {
                    self.video_tcp = None;
                    self.pending_video_tx.clear();
                    self.pending_video_off = 0;
                    let now = self.now_ns();
                    self.protocol.handle_input(
                        now,
                        ProtocolInput::TcpClosed {
                            channel: ChannelId::VideoTcp,
                        },
                        &mut self.rng,
                    )?;
                    return Ok(());
                }
                Ok(mut rem) => {
                    while rem > 0 {
                        let Some(front_len) = self.pending_video_tx.front().map(Vec::len) else {
                            self.pending_video_off = 0;
                            break;
                        };
                        let avail = front_len - self.pending_video_off;
                        if rem >= avail {
                            rem -= avail;
                            self.pending_video_tx.pop_front();
                            self.pending_video_off = 0;
                        } else {
                            self.pending_video_off += rem;
                            rem = 0;
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    return Ok(());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(_) => {
                    self.video_tcp = None;
                    self.pending_video_tx.clear();
                    self.pending_video_off = 0;
                    let now = self.now_ns();
                    self.protocol.handle_input(
                        now,
                        ProtocolInput::TcpClosed {
                            channel: ChannelId::VideoTcp,
                        },
                        &mut self.rng,
                    )?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn drain_pending_video_blocking(&mut self) -> Result<(), CoreError> {
        while !self.pending_video_tx.is_empty() {
            self.try_drain_pending_video()?;
            if self.pending_video_tx.is_empty() {
                break;
            }
            let Some(stream) = self.video_tcp.as_ref() else {
                self.pending_video_tx.clear();
                self.pending_video_off = 0;
                break;
            };
            if stream.writable().await.is_err() {
                self.video_tcp = None;
                self.pending_video_tx.clear();
                self.pending_video_off = 0;
                let now = self.now_ns();
                self.protocol.handle_input(
                    now,
                    ProtocolInput::TcpClosed {
                        channel: ChannelId::VideoTcp,
                    },
                    &mut self.rng,
                )?;
                break;
            }
        }
        Ok(())
    }

    fn close_channel(&mut self, channel: ChannelId) {
        match channel {
            ChannelId::ControlTcp => self.control_tcp = None,
            ChannelId::EventTcp => self.event_tcp = None,
            ChannelId::VideoTcp => {
                self.video_tcp = None;
                self.pending_video_tx.clear();
                self.pending_video_off = 0;
            }
            ChannelId::AudioDataUdp => self.audio_data_udp = None,
            ChannelId::AudioControlUdp => {
                self.audio_control_udp = None;
                self.last_audio_ctrl_peer = None;
            }
            ChannelId::TimingUdp => {
                self.timing_udp = None;
                self.last_timing_peer = None;
            }
        }
    }
}

impl<R: RngSource> TokioAirPlay2Client<AirPlay2Session, R> {
    /// Queues and flushes a non-blocking encrypted RTSP `SET_PARAMETER` carrying DMAP/DAAP
    /// Now-Playing track metadata (`application/x-dmap-tagged`).
    pub async fn set_now_playing_metadata(
        &mut self,
        metadata: &NowPlayingMetadata,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let now = self.now_ns();
        self.protocol.set_now_playing_metadata(now, metadata)?;
        self.flush_outputs_realtime().await
    }

    /// Queues and flushes a non-blocking encrypted RTSP `SET_PARAMETER` carrying PNG or JPEG
    /// album artwork (`image/png` or `image/jpeg`).
    pub async fn set_artwork(
        &mut self,
        mime_type: &str,
        image_bytes: &[u8],
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let now = self.now_ns();
        self.protocol.set_artwork(now, mime_type, image_bytes)?;
        self.flush_outputs_realtime().await
    }

    /// Queues and flushes a non-blocking encrypted RTSP `SET_PARAMETER` carrying track playback
    /// progress (`text/parameters`, `"progress: start/curr/end\r\n"`).
    pub async fn set_playback_progress(
        &mut self,
        progress: PlaybackProgress,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let now = self.now_ns();
        self.protocol.set_playback_progress(now, progress)?;
        self.flush_outputs_realtime().await
    }

    /// Queues and flushes a non-blocking encrypted RTSP `SET_PARAMETER` carrying track playback
    /// progress computed from microsecond position and length.
    pub async fn set_playback_progress_us(
        &mut self,
        position_us: u64,
        length_us: u64,
    ) -> Result<Vec<SessionEvent>, CoreError> {
        let now = self.now_ns();
        self.protocol
            .set_playback_progress_us(now, position_us, length_us)?;
        self.flush_outputs_realtime().await
    }
}

async fn readable_opt_tcp(stream: &Option<TcpStream>) -> std::io::Result<()> {
    match stream.as_ref() {
        Some(s) => s.readable().await,
        None => std::future::pending().await,
    }
}

async fn writable_opt_tcp(stream: &Option<TcpStream>, enabled: bool) -> std::io::Result<()> {
    match stream.as_ref() {
        Some(s) if enabled => s.writable().await,
        _ => std::future::pending().await,
    }
}

async fn notify_opt(notify: &tokio::sync::Notify, enabled: bool) {
    if enabled {
        notify.notified().await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn write_all_vectored_tcp(
    stream: &mut TcpStream,
    buffers: &[Vec<u8>],
) -> std::io::Result<()> {
    let mut buf_idx = 0usize;
    let mut byte_off = 0usize;

    while buf_idx < buffers.len() {
        if byte_off >= buffers[buf_idx].len() {
            buf_idx += 1;
            byte_off = 0;
            continue;
        }

        let mut slices = [IoSlice::new(&[]); 8];
        let mut count = 0usize;
        for (i, b) in buffers[buf_idx..].iter().take(8).enumerate() {
            let slice = if i == 0 { &b[byte_off..] } else { b.as_slice() };
            if !slice.is_empty() {
                slices[count] = IoSlice::new(slice);
                count += 1;
            }
        }
        if count == 0 {
            break;
        }

        let written = stream.write_vectored(&slices[..count]).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole vectored TCP buffer",
            ));
        }

        let mut rem = written;
        while rem > 0 && buf_idx < buffers.len() {
            let avail = buffers[buf_idx].len() - byte_off;
            if rem >= avail {
                rem -= avail;
                buf_idx += 1;
                byte_off = 0;
            } else {
                byte_off += rem;
                rem = 0;
            }
        }
    }
    Ok(())
}

async fn read_opt_tcp(stream: &mut Option<TcpStream>, buf: &mut [u8]) -> std::io::Result<usize> {
    match stream.as_mut() {
        Some(s) => s.read(buf).await,
        None => std::future::pending().await,
    }
}

async fn recv_opt_udp(
    socket: &mut Option<UdpSocket>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket.as_mut() {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

async fn sleep_opt_deadline(epoch: Instant, deadline_ns: Option<TimestampNs>) {
    match deadline_ns {
        Some(ns) => tokio::time::sleep_until(epoch + Duration::from_nanos(ns)).await,
        None => std::future::pending().await,
    }
}

async fn sleep_opt_instant(deadline: Option<Instant>) {
    match deadline {
        Some(inst) => tokio::time::sleep_until(inst).await,
        None => std::future::pending().await,
    }
}

/// Asynchronous Direct-IP Travel Mode probe: connects to an AirPlay 2 receiver via
/// `tokio::net::TcpStream`, transmits `GET /info RTSP/1.0`, and decodes the response via
/// [`HttpByteDecoder`] and [`parse_get_info_http_message`].
///
/// Enforces LAN/local scope policy by default (`allow_non_lan = false`), unconditionally
/// rejecting cloud metadata endpoints (`169.254.169.254`). Use [`probe_direct_ip_async_with_policy`]
/// to explicitly opt in to non-LAN/public targets.
pub async fn probe_direct_ip_async(
    addr_str: &str,
    timeout_dur: Duration,
) -> Result<DiscoveredDevice, CoreError> {
    probe_direct_ip_async_with_policy(addr_str, timeout_dur, false).await
}

/// Asynchronous Direct-IP Travel Mode probe with explicit non-LAN scope policy:
/// - Always rejects cloud metadata (`169.254.169.254`, `::ffff:169.254.169.254`, `fd00:ec2::254`),
///   unspecified, and multicast targets, even when `allow_non_lan == true`.
/// - Rejects [`crate::discovery::DirectIpScope::PublicNonLan`] targets unless `allow_non_lan == true`.
pub async fn probe_direct_ip_async_with_policy(
    addr_str: &str,
    timeout_dur: Duration,
    allow_non_lan: bool,
) -> Result<DiscoveredDevice, CoreError> {
    let normalized_addr = normalize_direct_ip_addr(addr_str);

    let mut addrs = timeout(timeout_dur, lookup_host(&normalized_addr))
        .await
        .map_err(|_| {
            CoreError::Network(format!(
                "timed out resolving direct-IP address '{addr_str}'"
            ))
        })?
        .map_err(|e| {
            CoreError::InvalidArgument(format!("invalid direct-IP address '{addr_str}': {e}"))
        })?;

    let sock_addr = addrs
        .next()
        .ok_or_else(|| CoreError::InvalidArgument(format!("could not resolve '{addr_str}'")))?;

    validate_direct_ip_target(sock_addr.ip(), allow_non_lan)?;

    let mut stream = timeout(timeout_dur, TcpStream::connect(sock_addr))
        .await
        .map_err(|_| {
            CoreError::Network(format!("timed out connecting to direct-IP '{sock_addr}'"))
        })??;

    configure_tokio_control_tcp(&stream);

    let req = build_get_info_request(&sock_addr.to_string());
    timeout(timeout_dur, stream.write_all(&req))
        .await
        .map_err(|_| CoreError::Network("timed out sending GET /info request".to_string()))??;

    let mut decoder = HttpByteDecoder::new();
    let mut chunk = [0u8; 2048];
    let deadline = Instant::now() + timeout_dur;

    let msg = loop {
        if let Some(m) = decoder.next_message()? {
            break m;
        }
        let n = timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| {
                CoreError::Network("timed out reading GET /info response".to_string())
            })??;
        if n == 0 {
            return Err(CoreError::Network(
                "unexpected EOF while reading GET /info response".to_string(),
            ));
        }
        decoder.feed(&chunk[..n]);
    };

    parse_get_info_http_message(&msg, sock_addr.ip(), sock_addr.port())
}

async fn send_mdns_query_async(
    socket: &UdpSocket,
    target_addr: SocketAddr,
    query_pkt: &[u8],
    multicast_ifaces: Option<&[Ipv4Addr]>,
) -> Result<(), CoreError> {
    let Some(ifaces) = multicast_ifaces else {
        socket.send_to(query_pkt, target_addr).await?;
        return Ok(());
    };

    let mut sent_any = false;
    let mut last_err: Option<std::io::Error> = None;
    for &iface_ip in ifaces {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if let Err(err) =
                crate::discovery::set_socket_multicast_if_v4_fd(socket.as_raw_fd(), iface_ip)
            {
                last_err = Some(err);
                continue;
            }
        }
        #[cfg(not(unix))]
        let _ = iface_ip;

        match socket.send_to(query_pkt, target_addr).await {
            Ok(_) => sent_any = true,
            Err(err) => last_err = Some(err),
        }
    }

    if sent_any {
        Ok(())
    } else {
        let detail = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no active IPv4 multicast interfaces".to_string());
        Err(CoreError::Network(format!(
            "failed to send mDNS query on any interface: {detail}"
        )))
    }
}

/// Asynchronous mDNS query helper sending DNS-SD `QM` (`QCLASS = 0x0001`, `QU = 0`) PTR queries
/// for `_airplay._tcp.local.` and `_raop._tcp.local.` to `target_addr` over `tokio::net::UdpSocket`.
pub async fn discover_mdns_on_target_async(
    target_addr: SocketAddr,
    timeout_dur: Duration,
) -> Result<Vec<DiscoveredDevice>, CoreError> {
    let (std_socket, multicast_ifaces) = open_mdns_udp_socket(target_addr)?;
    std_socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(std_socket)?;

    let query_pkt = build_mdns_ptr_query(&["_airplay._tcp.local", "_raop._tcp.local"]);
    send_mdns_query_async(
        &socket,
        target_addr,
        &query_pkt,
        multicast_ifaces.as_deref(),
    )
    .await?;

    let start = Instant::now();
    let deadline = start + timeout_dur;
    let mut retransmit_at = if timeout_dur >= MDNS_RETRANSMIT_MIN_TIMEOUT {
        Some(start + MDNS_RETRANSMIT_DELAY)
    } else {
        None
    };

    let mut cache = MdnsRecordCache::new();
    let mut recv_buf = vec![0u8; MDNS_RECV_BUF_BYTES];

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }

        if let Some(retry_at) = retransmit_at {
            if now >= retry_at {
                let _ = send_mdns_query_async(
                    &socket,
                    target_addr,
                    &query_pkt,
                    multicast_ifaces.as_deref(),
                )
                .await;
                retransmit_at = None;
            }
        }

        let next_wake = match retransmit_at {
            Some(retry_at) => deadline.min(retry_at),
            None => deadline,
        };

        match timeout_at(next_wake, socket.recv_from(&mut recv_buf)).await {
            Ok(Ok((n, src_addr))) => {
                let _ = cache.ingest_packet(&recv_buf[..n], src_addr.ip());
            }
            Ok(Err(_)) => {
                // Keep reading until deadline on transient recv_from errors.
                let pause_until = (Instant::now() + Duration::from_millis(20)).min(next_wake);
                tokio::time::sleep_until(pause_until).await;
            }
            Err(_) => {
                if retransmit_at.is_none() && Instant::now() >= deadline {
                    break;
                }
            }
        }
    }

    Ok(cache.materialize_devices())
}

/// Asynchronous RFC 6762 mDNS discovery for `_airplay._tcp.local.` and `_raop._tcp.local.`
/// over UDP multicast (`224.0.0.251:5353`), with an optional Direct-IP Travel Mode fallback.
pub async fn discover_receivers_async(
    timeout_dur: Duration,
    direct_ip_fallback: Option<&str>,
) -> Result<Vec<DiscoveredDevice>, CoreError> {
    let target_addr = SocketAddr::new(IpAddr::V4(MDNS_MULTICAST_V4), MDNS_PORT);
    let mut devices = match discover_mdns_on_target_async(target_addr, timeout_dur).await {
        Ok(found) => found,
        Err(_) if direct_ip_fallback.is_some() => Vec::new(),
        Err(err) => return Err(err),
    };

    if let Some(ip_str) = direct_ip_fallback {
        let probe_timeout = timeout_dur.max(Duration::from_millis(1500));
        let direct_dev = probe_direct_ip_async(ip_str, probe_timeout).await?;
        if let Some(existing) = devices
            .iter_mut()
            .find(|d| d.id.eq_ignore_ascii_case(&direct_dev.id))
        {
            existing.merge_from(&direct_dev);
        } else {
            devices.push(direct_dev);
        }
    }

    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airplay2::video::MirrorCipherMode;
    use crate::bplist::{encode_bplist, BplistValue};
    use crate::discovery::DiscoverySource;
    use crate::sans_io::TimingMode;
    use std::collections::BTreeMap;
    use tokio::net::TcpListener;

    struct MockSansIoProtocol {
        out_queue: VecDeque<ProtocolOutput>,
        next_timeout: Option<TimestampNs>,
    }

    impl MockSansIoProtocol {
        fn new(control_port: u16) -> Self {
            let mut q = VecDeque::new();
            q.push_back(ProtocolOutput::ConnectTcp {
                channel: ChannelId::ControlTcp,
                port: control_port,
            });
            Self {
                out_queue: q,
                next_timeout: None,
            }
        }
    }

    impl SansIoProtocol for MockSansIoProtocol {
        fn handle_input(
            &mut self,
            now_ns: TimestampNs,
            input: ProtocolInput<'_>,
            _rng: &mut dyn RngSource,
        ) -> Result<(), CoreError> {
            match input {
                ProtocolInput::TcpConnected {
                    channel: ChannelId::ControlTcp,
                    ..
                } => {
                    self.out_queue.push_back(ProtocolOutput::SendTcp {
                        channel: ChannelId::ControlTcp,
                        bytes: b"PING".to_vec(),
                    });
                }
                ProtocolInput::TcpBytes {
                    channel: ChannelId::ControlTcp,
                    data,
                } if data == b"PONG" => {
                    self.out_queue.push_back(ProtocolOutput::BindUdp {
                        channel: ChannelId::AudioControlUdp,
                    });
                }
                ProtocolInput::UdpBound {
                    channel: ChannelId::AudioControlUdp,
                    local_port,
                } => {
                    self.next_timeout = Some(now_ns + 5_000_000);
                    self.out_queue.push_back(ProtocolOutput::Event(
                        SessionEvent::TimingNegotiated {
                            mode: TimingMode::PtpConfirmed,
                            clock_id: local_port as u64,
                        },
                    ));
                }
                ProtocolInput::RequestTeardown => {
                    self.out_queue.push_back(ProtocolOutput::CloseChannel {
                        channel: ChannelId::ControlTcp,
                    });
                    self.out_queue
                        .push_back(ProtocolOutput::Event(SessionEvent::Torndown));
                }
                _ => {}
            }
            Ok(())
        }

        fn poll_output(&mut self) -> Option<ProtocolOutput> {
            self.out_queue.pop_front()
        }

        fn poll_timeout(&self) -> Option<TimestampNs> {
            self.next_timeout
        }

        fn handle_timeout(
            &mut self,
            _now_ns: TimestampNs,
            _rng: &mut dyn RngSource,
        ) -> Result<(), CoreError> {
            self.next_timeout = None;
            self.out_queue
                .push_back(ProtocolOutput::Event(SessionEvent::StreamingReady {
                    video_cipher: MirrorCipherMode::HapDataStreamChaCha,
                    event_port: 7001,
                    audio_data_port: 7002,
                    audio_control_port: 7003,
                    video_data_port: 7004,
                }));
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_tokio_airplay2_client_drives_sans_io_protocol() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.expect("read PING");
            assert_eq!(&buf, b"PING");
            stream.write_all(b"PONG").await.expect("write PONG");
        });

        let proto = MockSansIoProtocol::new(addr.port());
        let mut client = TokioAirPlay2Client::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proto);

        let ready_ev = client
            .drive_until_streaming_ready()
            .await
            .expect("drive until streaming ready");
        assert!(matches!(
            ready_ev,
            SessionEvent::StreamingReady {
                video_cipher: MirrorCipherMode::HapDataStreamChaCha,
                ..
            }
        ));

        let timing_ev = client.pop_event().expect("queued timing event");
        assert!(matches!(
            timing_ev,
            SessionEvent::TimingNegotiated {
                mode: TimingMode::PtpConfirmed,
                ..
            }
        ));

        let td_events = client.request_teardown().await.expect("teardown");
        assert_eq!(td_events, vec![SessionEvent::Torndown]);
        server_task.await.expect("join server");
    }

    #[tokio::test]
    async fn test_probe_direct_ip_async_roundtrip() {
        let mut root_map = BTreeMap::new();
        root_map.insert(
            "deviceID".to_string(),
            BplistValue::String("AA:BB:CC:DD:EE:FF".to_string()),
        );
        root_map.insert(
            "name".to_string(),
            BplistValue::String("Async Apple TV 4K".to_string()),
        );
        root_map.insert(
            "model".to_string(),
            BplistValue::String("AppleTV14,1".to_string()),
        );
        root_map.insert(
            "features".to_string(),
            BplistValue::UInt(0x3C17_7FDE_4A7F_DFD5),
        );
        let bplist_bytes = encode_bplist(&BplistValue::Dict(root_map));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind async mock Apple TV");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut req_buf = [0u8; 512];
            let n = stream.read(&mut req_buf).await.expect("read req");
            assert!(String::from_utf8_lossy(&req_buf[..n]).starts_with("GET /info RTSP/1.0"));

            let hdr = format!(
                "RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
                bplist_bytes.len()
            );
            stream.write_all(hdr.as_bytes()).await.expect("write hdr");
            stream.write_all(&bplist_bytes).await.expect("write body");
        });

        let dev = probe_direct_ip_async(&addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe_direct_ip_async ok");
        server.await.expect("server join");

        assert_eq!(dev.id, "AA:BB:CC:DD:EE:FF");
        assert_eq!(dev.name, "Async Apple TV 4K");
        assert_eq!(dev.model, "AppleTV14,1");
        assert!(dev.can_screen_mirror());
        assert_eq!(dev.discovery_source, DiscoverySource::DirectIpGetInfo);
    }

    #[tokio::test]
    async fn test_vectored_tcp_coalescing_and_step_with_notifiers() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut rx = [0u8; 16];
            stream.read_exact(&mut rx).await.expect("read coalesced");
            (rx, stream)
        });

        let proto = MockSansIoProtocol::new(addr.port());
        let mut client = TokioAirPlay2Client::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proto);
        // Connect and flush initial "PING" (4B)
        let _ = client.flush_outputs().await.expect("initial flush");

        // Enqueue 3 consecutive SendTcp chunks (12B total) + a trailing Event to verify peeked_output
        client
            .protocol_mut()
            .out_queue
            .push_back(ProtocolOutput::SendTcp {
                channel: ChannelId::ControlTcp,
                bytes: b"AAAA".to_vec(),
            });
        client
            .protocol_mut()
            .out_queue
            .push_back(ProtocolOutput::SendTcp {
                channel: ChannelId::ControlTcp,
                bytes: b"BBBB".to_vec(),
            });
        client
            .protocol_mut()
            .out_queue
            .push_back(ProtocolOutput::SendTcp {
                channel: ChannelId::ControlTcp,
                bytes: b"CCCC".to_vec(),
            });
        client
            .protocol_mut()
            .out_queue
            .push_back(ProtocolOutput::Event(SessionEvent::PinRequired));

        let evs = client.flush_outputs().await.expect("vectored flush");
        assert_eq!(evs, vec![SessionEvent::PinRequired]);
        let (received, _keep_server_alive) = server.await.expect("server join");
        assert_eq!(&received, b"PINGAAAABBBBCCCC");

        // Verify step_with_notifiers wakes immediately on pre-stored permits and external deadline
        let audio_notify = tokio::sync::Notify::new();
        let video_notify = tokio::sync::Notify::new();
        client.protocol_mut().next_timeout = Some(u64::MAX / 2);

        audio_notify.notify_one();
        let w1 = client
            .step_with_notifiers(&audio_notify, &video_notify, None)
            .await
            .expect("audio wake");
        assert!(matches!(w1, ClientStepWake::AudioNotified));

        video_notify.notify_one();
        let w2 = client
            .step_with_notifiers(&audio_notify, &video_notify, None)
            .await
            .expect("video wake");
        assert!(matches!(w2, ClientStepWake::VideoNotified));

        let ext = Instant::now() + Duration::from_millis(5);
        let w3 = client
            .step_with_notifiers(&audio_notify, &video_notify, Some(ext))
            .await
            .expect("external deadline wake");
        assert!(matches!(w3, ClientStepWake::ExternalDeadline));
    }

    #[tokio::test]
    async fn test_video_tcp_backpressure_never_blocks_realtime_audio_udp_or_timers() {
        let video_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind video listener");
        let video_port = video_listener.local_addr().expect("video addr").port();

        let audio_rx_sock = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind audio rx udp");
        let audio_port = audio_rx_sock.local_addr().expect("audio addr").port();

        let total_video_bytes: usize = 4 * 1024 * 1024; // 4 MiB burst (> loopback sk_sndbuf + sk_rcvbuf)
        let (paused_tx, paused_rx) = tokio::sync::oneshot::channel::<()>();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut vstream, _) = video_listener.accept().await.expect("accept video");
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                // Keep >= 2x Linux loopback MSS (2 * 65483 B) so Silly-Window-Syndrome avoidance
                // never stalls on 200 ms+ TCP_PROBE0 persist timers once reading resumes, while
                // staying far smaller than the 4 MiB test burst so WouldBlock is deterministic.
                let small: libc::c_int = 131_072;
                // SAFETY: `vstream` is a live open TCP socket and `&small` points to a valid
                // stack-allocated `libc::c_int` with exact length `size_of::<libc::c_int>()`.
                unsafe {
                    let _ = libc::setsockopt(
                        vstream.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_RCVBUF,
                        (&small as *const libc::c_int).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
            let _ = paused_tx.send(());
            // Hold reading paused while audio UDP packets pump concurrently!
            let _ = resume_rx.await;
            let mut got = vec![0u8; total_video_bytes];
            vstream.read_exact(&mut got).await.expect("read all video");
            got
        });

        let mut proto = MockSansIoProtocol {
            out_queue: VecDeque::from([ProtocolOutput::ConnectTcp {
                channel: ChannelId::VideoTcp,
                port: video_port,
            }]),
            next_timeout: Some(u64::MAX / 2),
        };
        // Queue 8 x 512 KiB = 4 MiB video chunks to guarantee kernel socket WouldBlock
        for idx in 0..8u8 {
            proto.out_queue.push_back(ProtocolOutput::SendTcp {
                channel: ChannelId::VideoTcp,
                bytes: vec![idx.wrapping_add(0xA0); 512 * 1024],
            });
        }

        let mut client = TokioAirPlay2Client::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proto);
        // Connect VideoTcp first
        let _ = client
            .open_tcp_channel(ChannelId::VideoTcp, video_port)
            .await;
        // Consume the ConnectTcp item queued in MockSansIoProtocol
        let _ = client.protocol_mut().poll_output();
        paused_rx.await.expect("server accepted");

        #[cfg(unix)]
        if let Some(ref vs) = client.video_tcp {
            use std::os::unix::io::AsRawFd;
            let small: libc::c_int = 131_072;
            // SAFETY: `vs` is a live open TCP socket and `&small` points to a valid
            // stack-allocated `libc::c_int` with exact length `size_of::<libc::c_int>()`.
            unsafe {
                let _ = libc::setsockopt(
                    vs.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&small as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }

        // Submit 4 MiB onto VideoTcp via flush_outputs_realtime() -> must return immediately (< 50 ms)
        // without blocking on the paused receiver!
        let t_submit = Instant::now();
        client
            .flush_outputs_realtime()
            .await
            .expect("realtime video submit");
        assert!(
            t_submit.elapsed() < Duration::from_millis(50),
            "flush_outputs_realtime blocked on VideoTcp!"
        );
        assert!(
            client.has_pending_video_tx(),
            "4 MiB burst against paused 4 KB receiver must leave pending_video_tx non-empty"
        );

        // While VideoTcp is completely stalled on WouldBlock, AudioDataUdp + audio_notify must
        // transmit immediately with zero head-of-line blocking!
        let audio_notify = tokio::sync::Notify::new();
        let video_notify = tokio::sync::Notify::new();
        // Even if video_notify is signaled, step_with_notifiers gates it while pending_video_tx > 0
        // and prioritizes audio_notify!
        video_notify.notify_one();
        audio_notify.notify_one();
        let wake = timeout(
            Duration::from_millis(50),
            client.step_with_notifiers(&audio_notify, &video_notify, None),
        )
        .await
        .expect("step_with_notifiers did not block")
        .expect("step ok");
        assert!(matches!(wake, ClientStepWake::AudioNotified));

        client
            .protocol_mut()
            .out_queue
            .push_back(ProtocolOutput::SendUdp {
                channel: ChannelId::AudioDataUdp,
                port: audio_port,
                bytes: b"ALAC_REALTIME_FRAME".to_vec(),
            });
        client
            .flush_outputs_realtime()
            .await
            .expect("flush audio while video stalled");

        let mut udp_rx = [0u8; 64];
        let (n_udp, _) = timeout(
            Duration::from_millis(50),
            audio_rx_sock.recv_from(&mut udp_rx),
        )
        .await
        .expect("audio UDP arrived during VideoTcp stall")
        .expect("udp recv");
        assert_eq!(&udp_rx[..n_udp], b"ALAC_REALTIME_FRAME");

        // Now unpause VideoTcp receiver and drain remaining bytes via blocking flush_outputs()
        let _ = resume_tx.send(());
        client
            .drain_pending_video_blocking()
            .await
            .expect("drain remaining video");
        assert!(!client.has_pending_video_tx());

        let received_video = server.await.expect("join video server");
        assert_eq!(received_video.len(), total_video_bytes);
        for idx in 0..8usize {
            let chunk = &received_video[idx * 512 * 1024..(idx + 1) * 512 * 1024];
            assert!(chunk.iter().all(|&b| b == (idx as u8).wrapping_add(0xA0)));
        }
    }

    #[tokio::test]
    async fn test_close_channel_discards_stalled_video_without_blocking_and_drain_wakes_caller() {
        use tokio::io::AsyncReadExt;
        use tokio::time::timeout;

        // Part A: `CloseChannel { VideoTcp }` in blocking `flush_outputs()` (used by teardown and
        // cipher reprobe) MUST discard stalled `pending_video_tx` immediately without hanging on a
        // zero-window / dead peer.
        let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind video listener A");
        let port_a = listener_a.local_addr().expect("addr A").port();
        let (accepted_a_tx, accepted_a_rx) = tokio::sync::oneshot::channel::<()>();
        let (_hold_a_tx, hold_a_rx) = tokio::sync::oneshot::channel::<()>();
        let server_a = tokio::spawn(async move {
            let (vstream, _) = listener_a.accept().await.expect("accept A");
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let small: libc::c_int = 4096;
                // SAFETY: `vstream` is a live open TCP socket and `&small` points to a valid
                // stack-allocated `libc::c_int` with exact length `size_of::<libc::c_int>()`.
                unsafe {
                    let _ = libc::setsockopt(
                        vstream.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_RCVBUF,
                        (&small as *const libc::c_int).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
            let _ = accepted_a_tx.send(());
            let _ = hold_a_rx.await;
        });

        let mut proto_a = MockSansIoProtocol {
            out_queue: VecDeque::new(),
            next_timeout: Some(u64::MAX / 2),
        };
        for _ in 0..8 {
            proto_a.out_queue.push_back(ProtocolOutput::SendTcp {
                channel: ChannelId::VideoTcp,
                bytes: vec![0xCC; 512 * 1024],
            });
        }
        let mut client_a = TokioAirPlay2Client::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proto_a);
        client_a
            .open_tcp_channel(ChannelId::VideoTcp, port_a)
            .await
            .expect("connect A");
        accepted_a_rx.await.expect("accepted A");
        #[cfg(unix)]
        if let Some(ref vs) = client_a.video_tcp {
            use std::os::unix::io::AsRawFd;
            let small: libc::c_int = 4096;
            // SAFETY: `vs` is a live open TCP socket and `&small` points to a valid
            // stack-allocated `libc::c_int` with exact length `size_of::<libc::c_int>()`.
            unsafe {
                let _ = libc::setsockopt(
                    vs.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&small as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        client_a
            .flush_outputs_realtime()
            .await
            .expect("stage stalled video");
        assert!(client_a.has_pending_video_tx());

        client_a
            .protocol_mut()
            .out_queue
            .push_back(ProtocolOutput::CloseChannel {
                channel: ChannelId::VideoTcp,
            });
        timeout(Duration::from_millis(50), client_a.flush_outputs())
            .await
            .expect("CloseChannel must never hang on stalled VideoTcp")
            .expect("flush close ok");
        assert!(!client_a.has_pending_video_tx());
        assert!(client_a.video_tcp.is_none());
        server_a.abort();

        // Part B: When `pending_video_tx` drains to empty at the top of `step_with_notifiers`, it
        // must immediately return `ClientStepWake::Events(_)` instead of sleeping until a timer.
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind video listener B");
        let port_b = listener_b.local_addr().expect("addr B").port();
        let total_b = 8 * 512 * 1024usize;
        let (accepted_b_tx, accepted_b_rx) = tokio::sync::oneshot::channel::<()>();
        let (resume_b_tx, resume_b_rx) = tokio::sync::oneshot::channel::<()>();
        let (drained_b_tx, drained_b_rx) = tokio::sync::oneshot::channel::<()>();
        let server_b = tokio::spawn(async move {
            let (mut vstream, _) = listener_b.accept().await.expect("accept B");
            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                let small: libc::c_int = 131_072;
                // SAFETY: `vstream` is a live open TCP socket and `&small` points to a valid
                // stack-allocated `libc::c_int` with exact length `size_of::<libc::c_int>()`.
                unsafe {
                    let _ = libc::setsockopt(
                        vstream.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_RCVBUF,
                        (&small as *const libc::c_int).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
            let _ = accepted_b_tx.send(());
            let _ = resume_b_rx.await;
            let mut sink = vec![0u8; total_b];
            let mut read_so_far = 0usize;
            while read_so_far < total_b {
                let n = vstream.read(&mut sink[read_so_far..]).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                read_so_far += n;
            }
            let _ = drained_b_tx.send(());
        });

        let mut proto_b = MockSansIoProtocol {
            out_queue: VecDeque::new(),
            next_timeout: Some(u64::MAX / 2),
        };
        for _ in 0..8 {
            proto_b.out_queue.push_back(ProtocolOutput::SendTcp {
                channel: ChannelId::VideoTcp,
                bytes: vec![0x55; 512 * 1024],
            });
        }
        let mut client_b = TokioAirPlay2Client::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proto_b);
        client_b
            .open_tcp_channel(ChannelId::VideoTcp, port_b)
            .await
            .expect("connect B");
        accepted_b_rx.await.expect("accepted B");
        #[cfg(unix)]
        if let Some(ref vs) = client_b.video_tcp {
            use std::os::unix::io::AsRawFd;
            let small: libc::c_int = 131_072;
            // SAFETY: `vs` is a live open TCP socket and `&small` points to a valid
            // stack-allocated `libc::c_int` with exact length `size_of::<libc::c_int>()`.
            unsafe {
                let _ = libc::setsockopt(
                    vs.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&small as *const libc::c_int).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        client_b
            .flush_outputs_realtime()
            .await
            .expect("stage video B");
        assert!(client_b.has_pending_video_tx());

        let audio_notify = tokio::sync::Notify::new();
        let video_notify = tokio::sync::Notify::new();
        // Unpause peer so `step_with_notifiers` drains `pending_video_tx` to empty (either in its
        // top-of-call `try_drain_pending_video()` or via `VideoWritable`) and wakes immediately
        // even with NO `audio_notify`/`video_notify` permits and an infinite timer!
        let _ = resume_b_tx.send(());
        while client_b.has_pending_video_tx() {
            let wake = timeout(
                Duration::from_millis(200),
                client_b.step_with_notifiers(&audio_notify, &video_notify, None),
            )
            .await
            .expect("step_with_notifiers must wake promptly on pending_video_tx drain")
            .expect("step B ok");
            assert!(matches!(wake, ClientStepWake::Events(_)));
        }
        drained_b_rx.await.expect("peer received all B bytes");
        let _ = server_b.await;
    }

    #[tokio::test]
    async fn test_discover_mdns_on_target_async_loopback_split_packets() {
        use crate::discovery::{decode_dns_name, encode_dns_name};

        let responder = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind async mock mDNS responder");
        let target_addr = responder.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            let mut rx = [0u8; 512];
            let (n, peer) = responder.recv_from(&mut rx).await.expect("recv query");
            // Assert 2-question QM query (QR=0, QDCOUNT=2, QCLASS=0x0001).
            assert_eq!(u16::from_be_bytes([rx[2], rx[3]]), 0);
            assert_eq!(u16::from_be_bytes([rx[4], rx[5]]), 2);
            let (_, next1) = decode_dns_name(&rx[..n], 12).expect("q1");
            assert_eq!(u16::from_be_bytes([rx[next1 + 2], rx[next1 + 3]]), 0x0001);

            // Split packet 1: PTR + SRV + TXT (mixed case, lowercase deviceid).
            let mut pkt1 = Vec::new();
            pkt1.extend_from_slice(&0u16.to_be_bytes());
            pkt1.extend_from_slice(&0x8400u16.to_be_bytes());
            pkt1.extend_from_slice(&0u16.to_be_bytes());
            pkt1.extend_from_slice(&3u16.to_be_bytes());
            pkt1.extend_from_slice(&0u16.to_be_bytes());
            pkt1.extend_from_slice(&0u16.to_be_bytes());

            // PTR
            encode_dns_name(&mut pkt1, "_airplay._tcp.local");
            pkt1.extend_from_slice(&12u16.to_be_bytes());
            pkt1.extend_from_slice(&0x0001u16.to_be_bytes());
            pkt1.extend_from_slice(&120u32.to_be_bytes());
            let mut ptr_rdata = Vec::new();
            encode_dns_name(&mut ptr_rdata, "Living Room._airplay._tcp.local");
            pkt1.extend_from_slice(&(ptr_rdata.len() as u16).to_be_bytes());
            pkt1.extend_from_slice(&ptr_rdata);

            // SRV
            encode_dns_name(&mut pkt1, "LIVING ROOM._AIRPLAY._TCP.LOCAL");
            pkt1.extend_from_slice(&33u16.to_be_bytes());
            pkt1.extend_from_slice(&0x8001u16.to_be_bytes());
            pkt1.extend_from_slice(&120u32.to_be_bytes());
            let mut srv_rdata = Vec::new();
            srv_rdata.extend_from_slice(&0u16.to_be_bytes());
            srv_rdata.extend_from_slice(&0u16.to_be_bytes());
            srv_rdata.extend_from_slice(&7000u16.to_be_bytes());
            encode_dns_name(&mut srv_rdata, "Living-Room.local");
            pkt1.extend_from_slice(&(srv_rdata.len() as u16).to_be_bytes());
            pkt1.extend_from_slice(&srv_rdata);

            // TXT
            encode_dns_name(&mut pkt1, "living room._airplay._tcp.local");
            pkt1.extend_from_slice(&16u16.to_be_bytes());
            pkt1.extend_from_slice(&0x8001u16.to_be_bytes());
            pkt1.extend_from_slice(&120u32.to_be_bytes());
            let mut txt_rdata = Vec::new();
            for entry in [
                "deviceid=02:aa:bb:cc:dd:01",
                "features=0x4A7FDFD5,0x3C177FDE",
                "model=AppleTV11,1",
            ] {
                txt_rdata.push(entry.len() as u8);
                txt_rdata.extend_from_slice(entry.as_bytes());
            }
            pkt1.extend_from_slice(&(txt_rdata.len() as u16).to_be_bytes());
            pkt1.extend_from_slice(&txt_rdata);

            responder.send_to(&pkt1, peer).await.expect("send pkt1");

            // Split packet 2: A record for living-room.local (lowercase) + unrelated A record.
            let mut pkt2 = Vec::new();
            pkt2.extend_from_slice(&0u16.to_be_bytes());
            pkt2.extend_from_slice(&0x8400u16.to_be_bytes());
            pkt2.extend_from_slice(&0u16.to_be_bytes());
            pkt2.extend_from_slice(&2u16.to_be_bytes());
            pkt2.extend_from_slice(&0u16.to_be_bytes());
            pkt2.extend_from_slice(&0u16.to_be_bytes());

            encode_dns_name(&mut pkt2, "other-host.local");
            pkt2.extend_from_slice(&1u16.to_be_bytes());
            pkt2.extend_from_slice(&0x8001u16.to_be_bytes());
            pkt2.extend_from_slice(&120u32.to_be_bytes());
            pkt2.extend_from_slice(&4u16.to_be_bytes());
            pkt2.extend_from_slice(&[192, 0, 2, 99]);

            encode_dns_name(&mut pkt2, "living-room.local");
            pkt2.extend_from_slice(&1u16.to_be_bytes());
            pkt2.extend_from_slice(&0x8001u16.to_be_bytes());
            pkt2.extend_from_slice(&120u32.to_be_bytes());
            pkt2.extend_from_slice(&4u16.to_be_bytes());
            pkt2.extend_from_slice(&[192, 0, 2, 50]);

            responder.send_to(&pkt2, peer).await.expect("send pkt2");
        });

        let devices = discover_mdns_on_target_async(target_addr, Duration::from_millis(250))
            .await
            .expect("async loopback discover");
        server.await.expect("join async responder");

        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, "02:AA:BB:CC:DD:01");
        assert_eq!(devices[0].name, "Living Room");
        assert_eq!(devices[0].ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)));
        assert_eq!(devices[0].port, 7000);
        assert_eq!(devices[0].model, "AppleTV11,1");
        assert!(devices[0].is_supported_screen_receiver());
    }

    #[tokio::test]
    async fn test_open_tcp_channel_timeout_returns_network_err_for_control_event_and_closes_video()
    {
        assert_eq!(TCP_CONNECT_TIMEOUT, Duration::from_secs(5));

        struct ClosedCaptureProto {
            closed_channels: Vec<ChannelId>,
        }
        impl SansIoProtocol for ClosedCaptureProto {
            fn handle_input(
                &mut self,
                _now_ns: TimestampNs,
                input: ProtocolInput<'_>,
                _rng: &mut dyn RngSource,
            ) -> Result<(), CoreError> {
                if let ProtocolInput::TcpClosed { channel } = input {
                    self.closed_channels.push(channel);
                }
                Ok(())
            }
            fn poll_output(&mut self) -> Option<ProtocolOutput> {
                None
            }
            fn poll_timeout(&self) -> Option<TimestampNs> {
                None
            }
            fn handle_timeout(
                &mut self,
                _now_ns: TimestampNs,
                _rng: &mut dyn RngSource,
            ) -> Result<(), CoreError> {
                Ok(())
            }
        }

        let target_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
        let mut client = TokioAirPlay2Client::new(
            target_ip,
            ClosedCaptureProto {
                closed_channels: Vec::new(),
            },
        );
        let short = Duration::from_millis(5);

        let ctrl_err = client
            .open_tcp_channel_with(
                ChannelId::ControlTcp,
                SocketAddr::new(target_ip, 7000),
                short,
                std::future::pending::<std::io::Result<TcpStream>>(),
            )
            .await
            .expect_err("ControlTcp connect timeout must return CoreError::Network");
        assert!(matches!(ctrl_err, CoreError::Network(_)));

        let ev_err = client
            .open_tcp_channel_with(
                ChannelId::EventTcp,
                SocketAddr::new(target_ip, 50001),
                short,
                std::future::pending::<std::io::Result<TcpStream>>(),
            )
            .await
            .expect_err("EventTcp connect timeout must return CoreError::Network");
        assert!(matches!(ev_err, CoreError::Network(_)));

        client
            .open_tcp_channel_with(
                ChannelId::VideoTcp,
                SocketAddr::new(target_ip, 50015),
                short,
                std::future::pending::<std::io::Result<TcpStream>>(),
            )
            .await
            .expect("VideoTcp connect timeout must feed TcpClosed cleanly");
        assert_eq!(client.protocol().closed_channels, vec![ChannelId::VideoTcp]);
    }

    #[test]
    fn test_handshake_budget_pauses_resumes_and_resets_attempt() {
        let t0 = Instant::now();
        let mut budget = HandshakeBudget::new(Duration::from_secs(15), Duration::from_millis(3500));

        assert_eq!(budget.total_elapsed(t0), Duration::ZERO);
        assert_eq!(budget.remaining_outer(t0), Duration::from_secs(15));
        assert_eq!(
            budget.remaining_ntp_fallback(t0),
            Duration::from_millis(3500)
        );
        assert_eq!(
            budget.next_deadline(t0, true),
            (t0 + Duration::from_millis(3500), true)
        );
        assert_eq!(
            budget.next_deadline(t0, false),
            (t0 + Duration::from_secs(15), false)
        );

        budget.resume_network(t0);
        budget.pause_for_pin(t0 + Duration::from_millis(400));

        // 45 seconds waiting for PIN entry must not consume network budget.
        let t_after_pin = t0 + Duration::from_secs(45);
        assert_eq!(
            budget.total_elapsed(t_after_pin),
            Duration::from_millis(400)
        );
        assert_eq!(
            budget.attempt_elapsed(t_after_pin),
            Duration::from_millis(400)
        );
        assert_eq!(
            budget.remaining_outer(t_after_pin),
            Duration::from_millis(14_600)
        );
        assert_eq!(
            budget.remaining_ntp_fallback(t_after_pin),
            Duration::from_millis(3100)
        );

        budget.resume_network(t_after_pin);
        let t_reset = t_after_pin + Duration::from_millis(600);
        budget.reset_attempt(t_reset);
        assert_eq!(budget.total_elapsed(t_reset), Duration::from_secs(1));
        assert_eq!(budget.attempt_elapsed(t_reset), Duration::ZERO);
        assert_eq!(budget.remaining_outer(t_reset), Duration::from_secs(14));
        assert_eq!(
            budget.remaining_ntp_fallback(t_reset),
            Duration::from_millis(3500)
        );

        // When remaining outer budget (1 s) is shorter than a fresh attempt's NTP fallback
        // limit (3.5 s), the outer deadline wins.
        let t_near_end = t_reset + Duration::from_secs(13);
        budget.reset_attempt(t_near_end);
        assert_eq!(budget.remaining_outer(t_near_end), Duration::from_secs(1));
        assert_eq!(
            budget.remaining_ntp_fallback(t_near_end),
            Duration::from_millis(3500)
        );
        assert_eq!(
            budget.next_deadline(t_near_end, true),
            (t_near_end + Duration::from_secs(1), false)
        );
    }

    #[tokio::test]
    async fn test_tokio_client_drops_spoofed_udp_and_validates_target_ip_in_send_udp() {
        use std::net::Ipv6Addr;

        struct UdpCaptureProtocol {
            bound_timing_port: Option<u16>,
            bound_audio_ctrl_port: Option<u16>,
            received: Vec<(ChannelId, u16, Vec<u8>)>,
            out: VecDeque<ProtocolOutput>,
        }

        impl UdpCaptureProtocol {
            fn new() -> Self {
                let mut out = VecDeque::new();
                out.push_back(ProtocolOutput::BindUdp {
                    channel: ChannelId::TimingUdp,
                });
                out.push_back(ProtocolOutput::BindUdp {
                    channel: ChannelId::AudioControlUdp,
                });
                Self {
                    bound_timing_port: None,
                    bound_audio_ctrl_port: None,
                    received: Vec::new(),
                    out,
                }
            }
        }

        impl SansIoProtocol for UdpCaptureProtocol {
            fn handle_input(
                &mut self,
                _now_ns: TimestampNs,
                input: ProtocolInput<'_>,
                _rng: &mut dyn RngSource,
            ) -> Result<(), CoreError> {
                match input {
                    ProtocolInput::UdpBound {
                        channel: ChannelId::TimingUdp,
                        local_port,
                    } => self.bound_timing_port = Some(local_port),
                    ProtocolInput::UdpBound {
                        channel: ChannelId::AudioControlUdp,
                        local_port,
                    } => self.bound_audio_ctrl_port = Some(local_port),
                    ProtocolInput::UdpDatagram {
                        channel,
                        src_port,
                        data,
                    } => {
                        self.received.push((channel, src_port, data.to_vec()));
                    }
                    _ => {}
                }
                Ok(())
            }

            fn poll_output(&mut self) -> Option<ProtocolOutput> {
                self.out.pop_front()
            }

            fn poll_timeout(&self) -> Option<TimestampNs> {
                None
            }

            fn handle_timeout(
                &mut self,
                _now_ns: TimestampNs,
                _rng: &mut dyn RngSource,
            ) -> Result<(), CoreError> {
                Ok(())
            }
        }

        // Verify IPv4-mapped IPv6 canonicalization cleanly matches equivalent IPv4 and rejects others.
        let target_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let mapped_match = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0002));
        let mapped_spoof = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001));
        assert!(ips_match(mapped_match, target_v4));
        assert!(!ips_match(mapped_spoof, target_v4));

        let mut client = TokioAirPlay2Client::new(target_v4, UdpCaptureProtocol::new());
        let _ = client.flush_outputs().await.expect("bind udp sockets");
        let timing_port = client.protocol().bound_timing_port.expect("timing port");
        let audio_ctrl_port = client
            .protocol()
            .bound_audio_ctrl_port
            .expect("audio ctrl port");

        let spoof_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind spoof");
        let auth_sock = UdpSocket::bind("127.0.0.2:0").await.expect("bind auth");
        let auth_port = auth_sock.local_addr().expect("auth addr").port();

        // Send spoofed datagrams from 127.0.0.1 to both TimingUdp and AudioControlUdp
        spoof_sock
            .send_to(
                b"spoof-timing",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), timing_port),
            )
            .await
            .expect("send spoof timing");
        spoof_sock
            .send_to(
                b"spoof-ctrl",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), audio_ctrl_port),
            )
            .await
            .expect("send spoof ctrl");

        // Drive two steps; spoofed packets must be dropped before updating peers or calling protocol
        client.step().await.expect("step 1");
        client.step().await.expect("step 2");
        assert!(
            client.last_timing_peer.is_none(),
            "spoofed TimingUdp packet must not hijack last_timing_peer"
        );
        assert!(
            client.last_audio_ctrl_peer.is_none(),
            "spoofed AudioControlUdp packet must not hijack last_audio_ctrl_peer"
        );
        assert!(
            client.protocol().received.is_empty(),
            "spoofed UDP packets must never reach protocol.handle_input"
        );

        // Send legitimate datagrams from authorized target_ip (127.0.0.2)
        auth_sock
            .send_to(b"legit-timing", SocketAddr::new(target_v4, timing_port))
            .await
            .expect("send legit timing");
        auth_sock
            .send_to(b"legit-ctrl", SocketAddr::new(target_v4, audio_ctrl_port))
            .await
            .expect("send legit ctrl");
        client.step().await.expect("step 3");
        client.step().await.expect("step 4");
        assert_eq!(
            client.last_timing_peer,
            Some(SocketAddr::new(target_v4, auth_port))
        );
        assert_eq!(
            client.last_audio_ctrl_peer,
            Some(SocketAddr::new(target_v4, auth_port))
        );
        assert_eq!(client.protocol().received.len(), 2);

        // Even if last_*_peer were somehow poisoned to a foreign IP, send_udp_bytes must refuse it
        // and send only to self.target_ip.
        let spoof_port = spoof_sock.local_addr().expect("spoof addr").port();
        client.last_audio_ctrl_peer =
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), auth_port));
        client
            .send_udp_bytes(ChannelId::AudioControlUdp, auth_port, b"safe-reply")
            .await
            .expect("send_udp_bytes");
        let mut rx = [0u8; 32];
        let (n, _) = timeout(Duration::from_millis(500), auth_sock.recv_from(&mut rx))
            .await
            .expect("authorized target must receive send_udp_bytes")
            .expect("recv");
        assert_eq!(&rx[..n], b"safe-reply");
        let _ = spoof_port;
    }

    #[tokio::test]
    async fn test_probe_direct_ip_async_with_policy_blocks_cloud_metadata_and_non_lan_by_default() {
        assert!(matches!(
            probe_direct_ip_async_with_policy(
                "169.254.169.254:7000",
                Duration::from_millis(50),
                true
            )
            .await,
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            probe_direct_ip_async_with_policy(
                "[::ffff:169.254.169.254]:7000",
                Duration::from_millis(50),
                true
            )
            .await,
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            probe_direct_ip_async("93.184.216.34:7000", Duration::from_millis(50)).await,
            Err(CoreError::InvalidArgument(_))
        ));
    }
}
