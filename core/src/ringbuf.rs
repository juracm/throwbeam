// Copyright (c) 2026 juracm
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lock-free, cache-line-padded SPSC ring buffers and pre-allocated zero-allocation frame pools.

use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::error::CoreError;
use crate::traits::{PixelFormat, VideoFrame, ZeroCopyBufferHandle};

/// Cache-line-aligned atomic index to prevent false sharing between producer and consumer cores.
#[repr(align(64))]
struct CachePaddedAtomicUsize(AtomicUsize);

/// Cache-line-aligned producer-private lock-out flag and single-writer telemetry counters.
#[repr(align(64))]
struct ProducerSide {
    busy: AtomicBool,
    pushed_count: AtomicU64,
    overrun_count: AtomicU64,
}

/// Cache-line-aligned consumer-private lock-out flag and single-writer telemetry counter.
#[repr(align(64))]
struct ConsumerSide {
    busy: AtomicBool,
    popped_count: AtomicU64,
}

#[inline]
fn inc_u64_single_writer(counter: &AtomicU64) {
    let cur = counter.load(Ordering::Relaxed);
    counter.store(cur.wrapping_add(1), Ordering::Relaxed);
}

/// RAII guard granting exclusive access to one side (producer or consumer) of the ring.
///
/// Acquired with a single non-blocking `compare_exchange`; released on drop (including unwind),
/// so a panicking `pop_with_slice` closure can never leave the consumer side locked.
struct RoleGuard<'a>(&'a AtomicBool);

impl<'a> RoleGuard<'a> {
    #[inline]
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self(flag))
    }
}

impl Drop for RoleGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Lock-free Single-Producer Single-Consumer (SPSC) bounded ring buffer.
///
/// Designed for the `<45ms` glass-to-glass latency pipeline between the capture/encoder thread
/// and the network transport thread with zero mutex contention.
///
/// # Soundness
///
/// The ring is shared through `&self` (e.g. inside an `Arc`), so the SPSC contract is enforced at
/// runtime rather than trusted: every producer operation holds a non-blocking producer lock-out
/// flag and every consumer operation holds a consumer lock-out flag. A second thread that calls a
/// producer (or consumer) method while another producer (or consumer) call is in flight is
/// rejected (`Err(item)` / `None`) instead of racing on `head`/`tail` or a slot. In the intended
/// one-producer/one-consumer usage the flags are never contended and cost one uncontended
/// `compare_exchange` per operation.
pub struct ZeroCopyRingBuffer<T, const CAPACITY: usize> {
    head: CachePaddedAtomicUsize,
    tail: CachePaddedAtomicUsize,
    producer: ProducerSide,
    consumer: ConsumerSide,
    slots: [UnsafeCell<MaybeUninit<T>>; CAPACITY],
}

// SAFETY: Slot ownership is handed between the (single, lock-out-enforced) producer and the
// (single, lock-out-enforced) consumer via Acquire/Release on `head`/`tail`. Moving the ring
// across threads moves its contained `T` values, which is sound because `T: Send`.
unsafe impl<T: Send, const CAPACITY: usize> Send for ZeroCopyRingBuffer<T, CAPACITY> {}
// SAFETY: Shared `&self` access enforces single-producer and single-consumer exclusivity via
// atomic `RoleGuard` lock-out flags and synchronizes slot ownership via Acquire/Release on
// `head`/`tail`; items are only moved between threads (`T: Send`) and `&T` is never shared.
unsafe impl<T: Send, const CAPACITY: usize> Sync for ZeroCopyRingBuffer<T, CAPACITY> {}

impl<T, const CAPACITY: usize> ZeroCopyRingBuffer<T, CAPACITY> {
    /// Creates a new lock-free ring buffer. `CAPACITY` must be at least 2.
    pub fn new() -> Self {
        assert!(CAPACITY >= 2, "ZeroCopyRingBuffer CAPACITY must be >= 2");
        let slots = std::array::from_fn(|_| UnsafeCell::new(MaybeUninit::uninit()));
        Self {
            head: CachePaddedAtomicUsize(AtomicUsize::new(0)),
            tail: CachePaddedAtomicUsize(AtomicUsize::new(0)),
            producer: ProducerSide {
                busy: AtomicBool::new(false),
                pushed_count: AtomicU64::new(0),
                overrun_count: AtomicU64::new(0),
            },
            consumer: ConsumerSide {
                busy: AtomicBool::new(false),
                popped_count: AtomicU64::new(0),
            },
            slots,
        }
    }

    /// Usable item capacity (`CAPACITY - 1` to distinguish full from empty without modulo ambiguity).
    #[inline]
    pub const fn usable_capacity(&self) -> usize {
        CAPACITY - 1
    }

    /// Returns the current number of items queued in the ring buffer.
    #[inline]
    pub fn len(&self) -> usize {
        let head = self.head.0.load(Ordering::Acquire);
        let tail = self.tail.0.load(Ordering::Acquire);
        (head + CAPACITY - tail) % CAPACITY
    }

    /// Returns `true` if no items are currently queued.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    fn try_lock_producer(&self) -> Option<RoleGuard<'_>> {
        RoleGuard::try_acquire(&self.producer.busy)
    }

    #[inline]
    fn try_lock_consumer(&self) -> Option<RoleGuard<'_>> {
        RoleGuard::try_acquire(&self.consumer.busy)
    }

    /// Attempts to enqueue `item` without blocking or allocating.
    ///
    /// Returns `Err(item)` if the ring buffer is full (counted in [`Self::overrun_count`]) or if
    /// another producer call is concurrently in flight (SPSC contract violation; not counted).
    #[inline]
    pub fn try_push(&self, item: T) -> Result<(), T> {
        let Some(_producer) = self.try_lock_producer() else {
            return Err(item);
        };
        self.push_locked(item)
    }

    /// Producer-side push. Caller must hold the producer lock-out guard.
    #[inline]
    fn push_locked(&self, item: T) -> Result<(), T> {
        let head = self.head.0.load(Ordering::Relaxed);
        let next_head = (head + 1) % CAPACITY;
        let tail = self.tail.0.load(Ordering::Acquire);

        if next_head == tail {
            inc_u64_single_writer(&self.producer.overrun_count);
            return Err(item);
        }

        // SAFETY: the producer guard makes this the only producer, and `next_head != tail`
        // means the consumer cannot be reading `slots[head]`, so the slot is exclusively ours.
        unsafe {
            (*self.slots[head].get()).write(item);
        }

        self.head.0.store(next_head, Ordering::Release);
        inc_u64_single_writer(&self.producer.pushed_count);
        Ok(())
    }

    /// Attempts to dequeue the oldest item without blocking.
    ///
    /// Returns `None` if the ring buffer is empty or if another consumer call is concurrently
    /// in flight (SPSC contract violation).
    #[inline]
    pub fn try_pop(&self) -> Option<T> {
        let _consumer = self.try_lock_consumer()?;
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);

        if tail == head {
            return None;
        }

        // SAFETY: the consumer guard makes this the only consumer; `tail != head` and the
        // Acquire load of `head` pair with the producer's Release store, so `slots[tail]` is
        // initialized and not concurrently accessed by the producer.
        let item = unsafe { (*self.slots[tail].get()).assume_init_read() };
        let next_tail = (tail + 1) % CAPACITY;

        self.tail.0.store(next_tail, Ordering::Release);
        inc_u64_single_writer(&self.consumer.popped_count);
        Some(item)
    }

    /// Consumer-side helper that drops all currently queued items and returns the count removed.
    #[inline]
    pub fn drain_all(&self) -> usize {
        let mut removed = 0usize;
        while self.try_pop().is_some() {
            removed += 1;
        }
        removed
    }

    /// Consumer-side latency bounder: if more than `keep_newest` items are currently queued,
    /// drops the oldest excess items so at most `keep_newest` newest items remain.
    ///
    /// Returns the number of stale items dropped.
    #[inline]
    pub fn trim_oldest_keeping(&self, keep_newest: usize) -> usize {
        let Some(_consumer) = self.try_lock_consumer() else {
            return 0;
        };
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let queued = (head + CAPACITY - tail) % CAPACITY;
        if queued <= keep_newest {
            return 0;
        }
        let to_drop = queued - keep_newest;
        let mut cur = tail;
        for _ in 0..to_drop {
            // SAFETY: consumer guard held and `cur` is within `[tail, head)` initialized range.
            unsafe {
                (*self.slots[cur].get()).assume_init_drop();
            }
            cur = (cur + 1) % CAPACITY;
            inc_u64_single_writer(&self.consumer.popped_count);
        }
        self.tail.0.store(cur, Ordering::Release);
        to_drop
    }

    /// Total items successfully pushed since creation.
    #[inline]
    pub fn pushed_count(&self) -> u64 {
        self.producer.pushed_count.load(Ordering::Relaxed)
    }

    /// Total items successfully popped since creation.
    #[inline]
    pub fn popped_count(&self) -> u64 {
        self.consumer.popped_count.load(Ordering::Relaxed)
    }

    /// Total push attempts rejected due to buffer full overrun.
    #[inline]
    pub fn overrun_count(&self) -> u64 {
        self.producer.overrun_count.load(Ordering::Relaxed)
    }
}

impl<T, const CAPACITY: usize> Default for ZeroCopyRingBuffer<T, CAPACITY> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const CAPACITY: usize> Drop for ZeroCopyRingBuffer<T, CAPACITY> {
    fn drop(&mut self) {
        while self.try_pop().is_some() {}
    }
}

/// Pre-allocated zero-allocation frame descriptor carried inside `FramePoolRingBuffer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroCopyFrameDescriptor {
    pub sequence: u64,
    pub width: u32,
    pub height: u32,
    pub pts_ns: u64,
    pub is_keyframe: bool,
    pub format: PixelFormat,
    pub handle: ZeroCopyBufferHandle,
}

/// Pre-allocated, zero-heap-allocation frame pool & lock-free SPSC ring buffer.
///
/// Pre-allocates `CAPACITY` fixed byte slots (`slot_capacity_bytes` each) at initialization so
/// both `DMA-BUF` descriptors and encoded H.264/HEVC access units travel from encoder to network
/// socket with zero `malloc`/`free` calls in the 60fps hot loop.
///
/// # Soundness
///
/// Payload slot `i` is only ever written by the producer while ring index `i` is free, and only
/// ever read by the consumer while the descriptor at ring index `i` is being popped. This invariant
/// requires every `RingSlot` handle to be minted internally by [`Self::push_encoded_slice`]
/// (`slot_index == ring head`); caller-supplied `RingSlot` handles are therefore rejected by
/// [`Self::push_zero_copy_descriptor`], and [`Self::pop_with_slice`] re-validates every handle.
///
/// # Examples
///
/// ```rust
/// # fn main() -> Result<(), throwbeam_core::CoreError> {
/// use throwbeam_core::{FramePoolRingBuffer, PixelFormat, ZeroCopyRingBuffer};
///
/// let ring = ZeroCopyRingBuffer::<u32, 4>::new();
/// assert_eq!(ring.usable_capacity(), 3);
/// assert_eq!(ring.try_push(42), Ok(()));
/// assert_eq!(ring.try_pop(), Some(42));
/// assert!(ring.is_empty());
///
/// let pool = FramePoolRingBuffer::<4>::new(256);
/// pool.push_encoded_slice(1, 1920, 1080, 16_666_667, true, PixelFormat::H264Avcc, &[0x65, 0x88])?;
/// let popped = pool.pop_with_slice(|desc, bytes| (desc.sequence, desc.is_keyframe, bytes.to_vec()));
/// assert_eq!(popped, Some((1, true, vec![0x65, 0x88])));
/// # Ok(())
/// # }
/// ```
pub struct FramePoolRingBuffer<const CAPACITY: usize> {
    ring: ZeroCopyRingBuffer<ZeroCopyFrameDescriptor, CAPACITY>,
    payload_pool: Box<[UnsafeCell<Vec<u8>>]>,
    slot_capacity_bytes: usize,
}

// SAFETY: `payload_pool` owns `Vec<u8>` buffers (`Send`) and `ring` owns `Copy` descriptors
// (`Send`); moving the pool to another thread transfers exclusive ownership of all slots.
unsafe impl<const CAPACITY: usize> Send for FramePoolRingBuffer<CAPACITY> {}
// SAFETY: `payload_pool` slots are accessed under the same producer/consumer `RoleGuard`
// lock-out and Acquire/Release `head`/`tail` ownership protocol as `ring` (see type-level
// soundness notes), so producer and consumer never alias the same payload slot.
unsafe impl<const CAPACITY: usize> Sync for FramePoolRingBuffer<CAPACITY> {}

impl<const CAPACITY: usize> FramePoolRingBuffer<CAPACITY> {
    /// Pre-allocates `CAPACITY` frame slots, each with `slot_capacity_bytes` of contiguous memory.
    pub fn new(slot_capacity_bytes: usize) -> Self {
        assert!(CAPACITY >= 2, "FramePoolRingBuffer CAPACITY must be >= 2");
        let mut pool = Vec::with_capacity(CAPACITY);
        for _ in 0..CAPACITY {
            pool.push(UnsafeCell::new(vec![0u8; slot_capacity_bytes]));
        }
        Self {
            ring: ZeroCopyRingBuffer::new(),
            payload_pool: pool.into_boxed_slice(),
            slot_capacity_bytes,
        }
    }

    /// Pre-allocated byte capacity of each payload slot.
    #[inline]
    pub fn slot_capacity_bytes(&self) -> usize {
        self.slot_capacity_bytes
    }

    #[inline]
    fn concurrent_producer_error() -> CoreError {
        CoreError::Unsupported(
            "FramePoolRingBuffer is single-producer: concurrent producer call rejected".to_string(),
        )
    }

    /// Pushes a pure zero-copy `DMA-BUF` frame descriptor into the lock-free ring.
    ///
    /// `ZeroCopyBufferHandle::RingSlot` handles are rejected with [`CoreError::InvalidArgument`]:
    /// ring slots are owned by the pool and may only be published via [`Self::push_encoded_slice`].
    #[inline]
    pub fn push_zero_copy_descriptor(
        &self,
        desc: ZeroCopyFrameDescriptor,
    ) -> Result<(), CoreError> {
        if let ZeroCopyBufferHandle::RingSlot { .. } = desc.handle {
            return Err(CoreError::InvalidArgument(
                "push_zero_copy_descriptor accepts only DMA-BUF handles; use push_encoded_slice \
                 to publish pool-owned RingSlot payloads"
                    .to_string(),
            ));
        }
        let _producer = self
            .ring
            .try_lock_producer()
            .ok_or_else(Self::concurrent_producer_error)?;
        self.ring
            .push_locked(desc)
            .map_err(|_| CoreError::RingBufferFull {
                capacity: self.ring.usable_capacity(),
            })
    }

    /// Copies encoded NALU bytes into the pre-allocated slot corresponding to the current producer
    /// head index (zero heap allocation) and publishes the descriptor atomically.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn push_encoded_slice(
        &self,
        sequence: u64,
        width: u32,
        height: u32,
        pts_ns: u64,
        is_keyframe: bool,
        format: PixelFormat,
        payload: &[u8],
    ) -> Result<(), CoreError> {
        if payload.len() > self.slot_capacity_bytes {
            return Err(CoreError::InvalidArgument(format!(
                "frame payload {} exceeds pre-allocated slot capacity {}",
                payload.len(),
                self.slot_capacity_bytes
            )));
        }

        // Hold the producer lock-out across BOTH the slot write and the descriptor publish so no
        // second producer can observe the same `head` and write the same slot.
        let _producer = self
            .ring
            .try_lock_producer()
            .ok_or_else(Self::concurrent_producer_error)?;

        let head = self.ring.head.0.load(Ordering::Relaxed);
        let next_head = (head + 1) % CAPACITY;
        let tail = self.ring.tail.0.load(Ordering::Acquire);
        if next_head == tail {
            inc_u64_single_writer(&self.ring.producer.overrun_count);
            return Err(CoreError::RingBufferFull {
                capacity: self.ring.usable_capacity(),
            });
        }

        let Some(slot_cell) = self.payload_pool.get(head) else {
            return Err(CoreError::InvalidArgument(format!(
                "ring head {head} outside payload pool ({} slots)",
                self.payload_pool.len()
            )));
        };
        // SAFETY: we are the only producer (guard held) and `next_head != tail`, so the consumer
        // is not reading slot `head` (it only reads the slot matching its current `tail`).
        unsafe {
            let slot_buf = &mut *slot_cell.get();
            match slot_buf.get_mut(..payload.len()) {
                Some(dst) => dst.copy_from_slice(payload),
                None => {
                    return Err(CoreError::InvalidArgument(format!(
                        "frame payload {} exceeds slot buffer length {}",
                        payload.len(),
                        slot_buf.len()
                    )))
                }
            }
        }

        let desc = ZeroCopyFrameDescriptor {
            sequence,
            width,
            height,
            pts_ns,
            is_keyframe,
            format,
            handle: ZeroCopyBufferHandle::RingSlot {
                slot_index: head,
                byte_len: payload.len(),
                stride: width,
            },
        };

        // SAFETY: producer guard is held and `next_head != tail` was verified above.
        unsafe {
            (*self.ring.slots[head].get()).write(desc);
        }
        self.ring.head.0.store(next_head, Ordering::Release);
        inc_u64_single_writer(&self.ring.producer.pushed_count);
        Ok(())
    }

    /// Pops the next frame descriptor and invokes `f` with a zero-copy borrow of the pre-allocated slot bytes
    /// (or empty slice for `DmaBuf` handles) before releasing the slot.
    ///
    /// Returns `None` if the ring is empty or another consumer call is concurrently in flight.
    /// A `RingSlot` handle that does not reference its own ring position or exceeds the slot
    /// capacity (which cannot be produced through the public API) yields an empty slice rather
    /// than panicking or aliasing a producer-owned slot.
    #[inline]
    pub fn pop_with_slice<F, R>(&self, f: F) -> Option<R>
    where
        F: FnOnce(&ZeroCopyFrameDescriptor, &[u8]) -> R,
    {
        let _consumer = self.ring.try_lock_consumer()?;
        let tail = self.ring.tail.0.load(Ordering::Relaxed);
        let head = self.ring.head.0.load(Ordering::Acquire);
        if tail == head {
            return None;
        }

        // SAFETY: consumer guard held; `tail != head` with Acquire on `head` means the descriptor
        // at `tail` is initialized and the producer will not touch ring index `tail` (nor payload
        // slot `tail`) until we advance `tail` with Release below. `ZeroCopyFrameDescriptor` is
        // `Copy`, so reading it out cannot cause a double drop even if `f` unwinds.
        let desc = unsafe { (*self.ring.slots[tail].get()).assume_init_read() };
        let slice: &[u8] = match desc.handle {
            ZeroCopyBufferHandle::RingSlot {
                slot_index,
                byte_len,
                ..
            } if slot_index == tail && byte_len <= self.slot_capacity_bytes => {
                match self.payload_pool.get(slot_index) {
                    Some(cell) => {
                        // SAFETY: slot `tail` is consumer-owned until `tail` is advanced (see above);
                        // the producer only writes slot `head != tail`.
                        unsafe { (&*cell.get()).get(..byte_len).unwrap_or(&[]) }
                    }
                    None => &[],
                }
            }
            _ => &[],
        };

        let result = f(&desc, slice);

        let next_tail = (tail + 1) % CAPACITY;
        self.ring.tail.0.store(next_tail, Ordering::Release);
        inc_u64_single_writer(&self.ring.consumer.popped_count);
        Some(result)
    }

    /// Drops all currently queued frame descriptors (consumer-side) and returns the count removed.
    #[inline]
    pub fn drain_all(&self) -> usize {
        self.ring.drain_all()
    }

    /// Bounds live video queueing latency without breaking H.264 P-frame reference chains:
    /// - If `len() <= soft_max_frames`, returns `(0, false)` (preserves every P-frame in order).
    /// - If a newer IDR keyframe (`is_keyframe == true`) is already queued ahead of `tail`,
    ///   advances `tail` directly to that newest IDR keyframe, returning `(dropped, false)`.
    /// - Otherwise, if `len() > hard_max_frames` (severe network stall), drops the stale P-frame
    ///   backlog and returns `(dropped, true)` so the caller requests an immediate fresh IDR.
    pub fn trim_for_low_latency(
        &self,
        soft_max_frames: usize,
        hard_max_frames: usize,
    ) -> (usize, bool) {
        let Some(_consumer) = self.ring.try_lock_consumer() else {
            return (0, false);
        };
        let tail = self.ring.tail.0.load(Ordering::Relaxed);
        let head = self.ring.head.0.load(Ordering::Acquire);
        let queued = (head + CAPACITY - tail) % CAPACITY;
        if queued <= soft_max_frames {
            return (0, false);
        }

        let mut latest_kf: Option<(usize, usize)> = None;
        let mut idx = tail;
        for offset in 0..queued {
            // SAFETY: consumer guard held; `idx` is an initialized slot in `[tail, head)` and
            // `ZeroCopyFrameDescriptor` is `Copy`.
            let desc = unsafe { (*self.ring.slots[idx].get()).assume_init_read() };
            if offset > 0 && desc.is_keyframe {
                latest_kf = Some((idx, offset));
            }
            idx = (idx + 1) % CAPACITY;
        }

        if let Some((kf_slot, skipped)) = latest_kf {
            self.ring.tail.0.store(kf_slot, Ordering::Release);
            for _ in 0..skipped {
                inc_u64_single_writer(&self.ring.consumer.popped_count);
            }
            return (skipped, false);
        }

        if queued > hard_max_frames {
            self.ring.tail.0.store(head, Ordering::Release);
            for _ in 0..queued {
                inc_u64_single_writer(&self.ring.consumer.popped_count);
            }
            return (queued, true);
        }

        (0, false)
    }

    /// Converts the oldest queued descriptor into an owned `VideoFrame` (convenience method).
    pub fn pop_video_frame(&self) -> Option<VideoFrame> {
        self.pop_with_slice(|desc, slice| VideoFrame {
            sequence: desc.sequence,
            width: desc.width,
            height: desc.height,
            pts_ns: desc.pts_ns,
            is_keyframe: desc.is_keyframe,
            format: desc.format,
            handle: desc.handle,
            inline_payload: slice.to_vec(),
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.ring.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    #[inline]
    pub fn pushed_count(&self) -> u64 {
        self.ring.pushed_count()
    }

    #[inline]
    pub fn popped_count(&self) -> u64 {
        self.ring.popped_count()
    }

    #[inline]
    pub fn overrun_count(&self) -> u64 {
        self.ring.overrun_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dmabuf_desc(seq: u64) -> ZeroCopyFrameDescriptor {
        ZeroCopyFrameDescriptor {
            sequence: seq,
            width: 1920,
            height: 1080,
            pts_ns: seq * 16_666_667,
            is_keyframe: false,
            format: PixelFormat::H264Avcc,
            handle: ZeroCopyBufferHandle::DmaBuf {
                fd: 7,
                stride: 7680,
                offset: 0,
                drm_modifier: 0,
            },
        }
    }

    #[test]
    fn test_push_zero_copy_descriptor_rejects_ring_slot_handles() {
        let pool = FramePoolRingBuffer::<4>::new(64);
        for (slot_index, byte_len) in [(0usize, 8usize), (3, 64), (999, 8), (0, usize::MAX)] {
            let mut forged = dmabuf_desc(1);
            forged.handle = ZeroCopyBufferHandle::RingSlot {
                slot_index,
                byte_len,
                stride: 0,
            };
            assert!(matches!(
                pool.push_zero_copy_descriptor(forged),
                Err(CoreError::InvalidArgument(_))
            ));
        }
        assert!(pool.is_empty());
        assert_eq!(pool.pushed_count(), 0);

        // DMA-BUF descriptors still flow through and pop with an empty payload slice.
        pool.push_zero_copy_descriptor(dmabuf_desc(42))
            .expect("dmabuf push");
        let popped = pool
            .pop_with_slice(|d, s| (d.sequence, s.len()))
            .expect("pop dmabuf");
        assert_eq!(popped, (42, 0));
    }

    #[test]
    fn test_pop_with_slice_never_panics_on_invalid_ring_slot() {
        // Forge an invalid descriptor directly into the inner ring (bypassing the public API) to
        // prove pop_with_slice degrades to an empty slice instead of indexing out of bounds.
        let pool = FramePoolRingBuffer::<4>::new(16);
        for handle in [
            ZeroCopyBufferHandle::RingSlot {
                slot_index: 9_999,
                byte_len: 4,
                stride: 0,
            },
            ZeroCopyBufferHandle::RingSlot {
                slot_index: 0,
                byte_len: 1_000_000,
                stride: 0,
            },
            // Valid bounds but references a slot other than its own ring position (aliasing).
            ZeroCopyBufferHandle::RingSlot {
                slot_index: 3,
                byte_len: 4,
                stride: 0,
            },
        ] {
            let mut d = dmabuf_desc(5);
            d.handle = handle;
            assert!(pool.ring.try_push(d).is_ok());
            let len = pool.pop_with_slice(|_, s| s.len()).expect("pop forged");
            assert_eq!(len, 0);
        }
    }

    #[test]
    fn test_concurrent_role_calls_are_rejected_not_raced() {
        let ring = ZeroCopyRingBuffer::<u32, 8>::new();

        // Simulate a producer call in flight on another thread.
        let held = ring.try_lock_producer().expect("producer lock");
        assert_eq!(ring.try_push(1), Err(1));
        assert_eq!(ring.overrun_count(), 0, "contention is not an overrun");
        drop(held);
        assert_eq!(ring.try_push(1), Ok(()));

        // Simulate a consumer call in flight on another thread.
        let held = ring.try_lock_consumer().expect("consumer lock");
        assert_eq!(ring.try_pop(), None);
        drop(held);
        assert_eq!(ring.try_pop(), Some(1));

        let pool = FramePoolRingBuffer::<4>::new(8);
        let held = pool.ring.try_lock_producer().expect("pool producer lock");
        assert!(matches!(
            pool.push_encoded_slice(0, 1, 1, 0, true, PixelFormat::H264Avcc, &[1, 2, 3]),
            Err(CoreError::Unsupported(_))
        ));
        assert!(matches!(
            pool.push_zero_copy_descriptor(dmabuf_desc(0)),
            Err(CoreError::Unsupported(_))
        ));
        drop(held);
        pool.push_encoded_slice(0, 1, 1, 0, true, PixelFormat::H264Avcc, &[1, 2, 3])
            .expect("push after release");

        let held = pool.ring.try_lock_consumer().expect("pool consumer lock");
        assert!(pool.pop_with_slice(|_, s| s.to_vec()).is_none());
        drop(held);
        assert_eq!(pool.pop_with_slice(|_, s| s.to_vec()), Some(vec![1, 2, 3]));
    }

    #[test]
    fn test_consumer_lock_released_when_closure_panics() {
        let pool = FramePoolRingBuffer::<4>::new(8);
        pool.push_encoded_slice(0, 1, 1, 0, true, PixelFormat::H264Avcc, &[9])
            .expect("push");
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pool.pop_with_slice(|_, _| panic!("consumer closure panic"))
        }));
        assert!(res.is_err());
        // Guard dropped on unwind: consumer side is usable again and the item was not consumed.
        assert_eq!(pool.pop_with_slice(|_, s| s.to_vec()), Some(vec![9]));
    }

    #[test]
    fn test_multi_producer_stress_never_duplicates_or_corrupts() {
        use std::sync::Arc;
        use std::thread;

        // Two producers + one consumer hammering a ring: lock-out turns races into rejected
        // pushes, so every popped value must be unique and well-formed.
        let ring = Arc::new(ZeroCopyRingBuffer::<u64, 16>::new());
        let per_producer = 2_000u64;
        let mut producers = Vec::new();
        for p in 0..2u64 {
            let r = Arc::clone(&ring);
            producers.push(thread::spawn(move || {
                for i in 0..per_producer {
                    let mut v = (p << 32) | i;
                    loop {
                        match r.try_push(v) {
                            Ok(()) => break,
                            Err(back) => {
                                v = back;
                                thread::yield_now();
                            }
                        }
                    }
                }
            }));
        }
        let consumer_ring = Arc::clone(&ring);
        let consumer = thread::spawn(move || {
            let mut seen = std::collections::BTreeSet::new();
            while (seen.len() as u64) < 2 * per_producer {
                if let Some(v) = consumer_ring.try_pop() {
                    assert!(seen.insert(v), "duplicate value {v:#x}");
                } else {
                    thread::yield_now();
                }
            }
            seen
        });
        for h in producers {
            h.join().expect("producer");
        }
        let seen = consumer.join().expect("consumer");
        assert_eq!(seen.len() as u64, 2 * per_producer);
        assert_eq!(ring.pushed_count(), 2 * per_producer);
        assert_eq!(ring.popped_count(), 2 * per_producer);
    }

    #[test]
    fn test_trim_oldest_keeping_and_video_low_latency_trim() {
        // 1. Audio-style SPSC ring wraparound trim + drain_all
        let ring = ZeroCopyRingBuffer::<u64, 8>::new();
        for i in 0..5 {
            ring.try_push(i).expect("push warmup");
        }
        assert_eq!(ring.drain_all(), 5);
        assert!(ring.is_empty());

        for i in 10..17 {
            ring.try_push(i).expect("push wrapped batch");
        }
        assert_eq!(ring.len(), 7);
        assert_eq!(ring.trim_oldest_keeping(4), 3);
        assert_eq!(ring.len(), 4);
        assert_eq!(ring.try_pop(), Some(13));
        assert_eq!(ring.try_pop(), Some(14));
        assert_eq!(ring.try_pop(), Some(15));
        assert_eq!(ring.try_pop(), Some(16));
        assert!(ring.is_empty());

        // 2. Video FramePoolRingBuffer: <= hard_max without IDR preserves P-frame chain
        let vring = FramePoolRingBuffer::<16>::new(32);
        for seq in 0..5u64 {
            vring
                .push_encoded_slice(
                    seq,
                    1920,
                    1080,
                    seq * 16_666_667,
                    seq == 0,
                    PixelFormat::H264Avcc,
                    &[seq as u8; 4],
                )
                .expect("push p-frames");
        }
        assert_eq!(vring.trim_for_low_latency(3, 8), (0, false));
        assert_eq!(vring.len(), 5);

        // 3. Queued newer IDR ahead of tail -> fast-forwards directly to newest IDR (needs_kf = false)
        vring
            .push_encoded_slice(
                5,
                1920,
                1080,
                5 * 16_666_667,
                true,
                PixelFormat::H264Avcc,
                &[0x65, 1, 2, 3],
            )
            .expect("push newer IDR");
        assert_eq!(vring.trim_for_low_latency(3, 8), (5, false));
        assert_eq!(vring.len(), 1);
        let (popped_seq, popped_kf, popped_bytes) = vring
            .pop_with_slice(|d, s| (d.sequence, d.is_keyframe, s.to_vec()))
            .expect("pop fast-forwarded IDR");
        assert_eq!(popped_seq, 5);
        assert!(popped_kf);
        assert_eq!(popped_bytes, vec![0x65, 1, 2, 3]);

        // 4. Severe pure P-frame backlog (> hard_max) -> drops backlog & signals needs_keyframe = true
        for seq in 10..20u64 {
            vring
                .push_encoded_slice(
                    seq,
                    1920,
                    1080,
                    seq * 16_666_667,
                    false,
                    PixelFormat::H264Avcc,
                    &[0x41, seq as u8],
                )
                .expect("push p-frame backlog");
        }
        assert_eq!(vring.trim_for_low_latency(3, 8), (10, true));
        assert!(vring.is_empty());
    }
}
