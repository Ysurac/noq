use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use bytes::Bytes;
use thiserror::Error;
use tracing::trace;

use super::Connection;
use crate::{
    Duration, FrameStats, Instant, PathId, TransportConfig, TransportError, VarInt,
    connection::PacketBuilder,
    frame::{Datagram, FrameStruct},
};

/// API to control datagram traffic
pub struct Datagrams<'a> {
    pub(super) conn: &'a mut Connection,
}

impl Datagrams<'_> {
    /// Queue an unreliable, unordered datagram for immediate transmission
    ///
    /// If `drop` is true, previously queued datagrams which are still unsent may be discarded to
    /// make space for this datagram, in order of oldest to newest. If `drop` is false, and there
    /// isn't enough space due to previously queued datagrams, this function will return
    /// `SendDatagramError::Blocked`. `Event::DatagramsUnblocked` will be emitted once datagrams
    /// have been sent.
    ///
    /// Returns `Err` iff a `len`-byte datagram cannot currently be sent.
    pub fn send(&mut self, data: Bytes, drop: bool) -> Result<(), SendDatagramError> {
        self.send_on(None, data, drop)
    }

    /// Like [`Self::send`], but pins the datagram to `path`.
    ///
    /// A pinned datagram is only sent on that path, whatever its [`PathStatus`], like a
    /// [`StreamAffinity::Sticky`] stream. `None`, or a path that is unknown or abandoned,
    /// leaves the datagram unpinned: any path the normal rules allow may send it.
    ///
    /// [`PathStatus`]: crate::PathStatus
    /// [`StreamAffinity::Sticky`]: crate::StreamAffinity::Sticky
    pub fn send_on(
        &mut self,
        path: Option<PathId>,
        data: Bytes,
        drop: bool,
    ) -> Result<(), SendDatagramError> {
        let path = self.live_path(path);
        if self.conn.datagrams.incoming.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        let max = self
            .max_size()
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        let datagrams = &mut self.conn.datagrams;
        if data.len() > max || !datagrams.outgoing.fits_when_empty(data.len()) {
            return Err(SendDatagramError::TooLarge);
        }
        if drop {
            datagrams.outgoing.make_space_for(data.len());
        } else if !datagrams.outgoing.has_space_for(data.len()) {
            datagrams.send_blocked = true;
            return Err(SendDatagramError::Blocked(data));
        }
        datagrams.outgoing.push_back_on(path, Datagram { data });
        Ok(())
    }

    fn live_path(&self, path: Option<PathId>) -> Option<PathId> {
        path.filter(|p| self.conn.paths.contains_key(p) && !self.conn.abandoned_paths.contains(p))
    }

    /// Queue many unreliable, unordered datagrams for transmission in a single call.
    ///
    /// This is the batch analogue of [`Self::send`], avoiding repeated connection checks.
    ///
    /// The batch is rejected atomically with the [`TooLarge`] error if any datagram
    /// in the batch is too large.
    ///
    /// `drop` selects the backpressure behaviour, matching [`Self::send`]:
    ///
    /// - `drop = true` drops the oldest queued datagrams to make room, so every element is queued
    ///   and `Ok(datagrams.len())` is returned.
    /// - `drop = false` queues elements until the send buffer is full, then stops and returns
    ///   `Ok(n)` for the `n` elements queued. The remaining elements are the caller's to retry once
    ///   space frees up.
    ///
    /// Returns `Err` if datagrams are unsupported by the peer or disabled locally.
    ///
    /// [`TooLarge`]: SendDatagramError::TooLarge
    pub fn send_many(
        &mut self,
        datagrams: &[Bytes],
        drop: bool,
    ) -> Result<usize, SendDatagramError> {
        self.send_many_on(None, datagrams, drop)
    }

    /// Like [`Self::send_many`], but pins every datagram to `path`, see [`Self::send_on`].
    pub fn send_many_on(
        &mut self,
        path: Option<PathId>,
        datagrams: &[Bytes],
        drop: bool,
    ) -> Result<usize, SendDatagramError> {
        let path = self.live_path(path);
        if self.conn.datagrams.incoming.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        let max = self
            .max_size()
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        let state = &mut self.conn.datagrams;
        if datagrams
            .iter()
            .any(|data| data.len() > max || !state.outgoing.fits_when_empty(data.len()))
        {
            return Err(SendDatagramError::TooLarge);
        }

        let mut queued = 0usize;
        for data in datagrams {
            if drop {
                state.outgoing.make_space_for(data.len());
            } else if !state.outgoing.has_space_for(data.len()) {
                state.send_blocked = true;
                break;
            }
            state
                .outgoing
                .push_back_on(path, Datagram { data: data.clone() });
            queued += 1;
        }

        Ok(queued)
    }

    /// Queues datagrams ahead of all others, behind those queued this way before. Not limited by
    /// the buffer: the caller keeps to [`Self::first_space`]. Too large ones are dropped.
    pub fn send_first(&mut self, datagrams: impl Iterator<Item = Bytes>) {
        let max = self.max_size().unwrap_or(0);
        for data in datagrams.filter(|d| d.len() <= max) {
            self.conn.datagrams.outgoing.push_first(Datagram { data });
        }
    }

    /// Room for [`Self::send_first`]: what the buffer has, and 64 KB when it is full
    pub fn first_space(&self) -> usize {
        let b = &self.conn.datagrams.outgoing;
        (b.capacity.saturating_add(64 * 1024)).saturating_sub(b.memory_used())
    }

    /// Compute the maximum size of datagrams that may be passed to `send_datagram`
    ///
    /// Returns `None` if datagrams are unsupported by the peer or disabled locally.
    ///
    /// This may change over the lifetime of a connection according to variation in the path MTU
    /// estimate. The peer can also enforce an arbitrarily small fixed limit, but if the peer's
    /// limit is large this is guaranteed to be a little over a kilobyte at minimum.
    ///
    /// Not necessarily the maximum size of received datagrams.
    ///
    /// When multipath is enabled, this is calculated using the smallest MTU across all
    /// available paths.
    pub fn max_size(&self) -> Option<usize> {
        // We use the conservative overhead bound for any packet number, reducing the budget by at
        // most 3 bytes, so that PN size fluctuations don't cause users sending maximum-size
        // datagrams to suffer avoidable packet loss.
        // The length field needs no more than the MTU's own varint, not the 8 bytes of
        // `Datagram::SIZE_BOUND`.
        let mtu = self.conn.current_mtu();
        let max_size = usize::from(mtu)
            - self.conn.predict_1rtt_overhead_no_pn()
            - (1 + VarInt::from(mtu).size());
        let limit = self
            .conn
            .peer_params
            .max_datagram_frame_size?
            .into_inner()
            .checked_sub(Datagram::SIZE_BOUND as u64)?;
        Some(limit.min(max_size as u64) as usize)
    }

    /// Receive an unreliable, unordered datagram
    pub fn recv(&mut self) -> Option<Bytes> {
        self.conn.datagrams.recv()
    }

    /// Drain up to `out.len()` buffered datagrams into `out`, in arrival order.
    ///
    /// This is the batch analogue of [`Self::recv`]: a single call takes many
    /// datagrams at once. `out` is filled from the front and overwritten in place;
    /// pass a slice of empty `Bytes` sized to the batch you want. Returns the number
    /// of datagrams written, which may be less than `out.len()` if fewer are buffered
    /// (0 if none). Any remaining datagrams stay queued for the next call.
    pub fn recv_many(&mut self, out: &mut [Bytes]) -> usize {
        self.conn.datagrams.recv_many(out)
    }

    /// Bytes available in the outgoing datagram buffer
    ///
    /// When greater than zero, [`send`](Self::send)ing a datagram of at most this size is
    /// guaranteed not to cause older datagrams to be dropped.
    pub fn send_buffer_space(&self) -> usize {
        self.conn.datagrams.outgoing.space()
    }

    /// The available paths' lowest minimum RTT ([`Duration::MAX`] without a path), and how long
    /// packets wait in the network: the paths' smoothed RTT over 1.5 times its minimum, on average
    /// over what is in flight; [`Duration::MAX`] for a round trip after a queue overflowed, as what
    /// it dropped is not sent again. Kept with
    /// [`TransportConfig::datagram_send_buffer_delay`](crate::TransportConfig::datagram_send_buffer_delay)
    pub fn paths_delay(&self) -> (Duration, Duration) {
        self.conn.datagrams.paths_delay
    }

    /// Bytes the outgoing datagram buffer holds at most, see
    /// [`TransportConfig::datagram_send_buffer_size`](crate::TransportConfig::datagram_send_buffer_size)
    pub fn send_buffer_capacity(&self) -> usize {
        self.conn.datagrams.outgoing.capacity
    }

    /// The usable paths' congestion windows, summed, in bytes. 0 unless
    /// [`TransportConfig::datagram_send_buffer_delay`](crate::TransportConfig::datagram_send_buffer_delay)
    /// is set.
    pub fn paths_window(&self) -> usize {
        self.conn.datagrams.paths_window
    }

    /// The available paths' lowest minimum RTT and highest RTT, while all of them have room: less
    /// than 80% of what the path carries is in flight, or that is not known yet. A rise of the RTT
    /// is then no queue of ours. `None` too unless
    /// [`TransportConfig::datagram_send_buffer_delay`](crate::TransportConfig::datagram_send_buffer_delay)
    /// is set, and with a congestion controller without a bandwidth estimate.
    pub fn spare_paths_rtt(&self) -> Option<(Duration, Duration)> {
        self.conn.datagrams.spare_paths_rtt
    }
}

/// Largest DATAGRAM frame to advertise for a receive buffer of `receive_buffer_size` bytes,
/// or `None` if even an empty datagram cannot fit.
///
/// The shortest frame header is the single type byte, so the payload of any frame within this
/// limit fits in an empty receive buffer.
pub(crate) fn max_datagram_frame_size(receive_buffer_size: usize) -> Option<usize> {
    receive_buffer_size
        .checked_sub(DatagramBuffer::OVERHEAD)
        .map(|max_payload| max_payload + 1)
}

pub(super) struct DatagramState {
    /// `None` when receiving datagrams is disabled locally
    incoming: Option<DatagramBuffer>,
    pub(super) outgoing: DatagramBuffer,
    pub(super) send_blocked: bool,
    /// See [`Datagrams::paths_window`]
    pub(super) paths_window: usize,
    /// See [`Datagrams::paths_delay`]
    pub(super) paths_delay: (Duration, Duration),
    /// When a path's queue last overflowed
    pub(super) overflowed: Option<Instant>,
    /// See [`Datagrams::spare_paths_rtt`]
    pub(super) spare_paths_rtt: Option<(Duration, Duration)>,
    /// See [`Connection::set_datagram_resend`]
    pub(super) keep: Option<fn(&[u8]) -> bool>,
}

impl DatagramState {
    pub(super) fn new(config: &TransportConfig) -> Self {
        Self {
            incoming: config.datagram_receive_buffer_size.map(DatagramBuffer::new),
            outgoing: DatagramBuffer::new(config.datagram_send_buffer_size),
            send_blocked: false,
            keep: None,
            paths_window: 0,
            paths_delay: (Duration::MAX, Duration::ZERO),
            overflowed: None,
            spare_paths_rtt: None,
        }
    }

    pub(super) fn received(&mut self, datagram: Datagram) -> Result<bool, TransportError> {
        let Some(incoming) = &mut self.incoming else {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "unexpected DATAGRAM frame",
            ));
        };

        let len = datagram.data.len();
        if !incoming.fits_when_empty(len) {
            return Err(TransportError::PROTOCOL_VIOLATION("oversized datagram"));
        }

        let was_empty = incoming.is_empty();
        incoming.make_space_for(len);
        incoming.push_back(datagram);
        Ok(was_empty)
    }

    /// Attempt to write a datagram frame into `buf`, consuming it from `self.outgoing`
    ///
    /// Datagrams pinned to `path_id` go first, then unpinned ones if `unpinned` allows.
    /// Returns whether a frame was written. At most `max_size` bytes will be written, including
    /// framing.
    pub(super) fn write<'a, 'b>(
        &mut self,
        buf: &mut PacketBuilder<'a, 'b>,
        stat: &mut FrameStats,
        path_id: PathId,
        unpinned: bool,
    ) -> bool {
        let Some((pinned, datagram)) = self.outgoing.pop_front_for(path_id, unpinned) else {
            return false;
        };

        if buf.frame_space_remaining() < datagram.size(true) {
            // Future work: we could be more clever about cramming small datagrams into
            // mostly-full packets when a larger one is queued first
            self.outgoing
                .push_front_on(pinned.then_some(path_id), datagram);
            return false;
        }

        if self.keep.is_some_and(|keep| keep(&datagram.data)) {
            buf.keep_datagram(datagram.data.clone());
        }
        buf.write_frame(datagram, stat);
        true
    }

    /// Queues lost datagrams again, in order, ahead of the others: on both `paths`, or once on
    /// any
    pub(super) fn resend(&mut self, lost: Vec<Bytes>, paths: Option<[PathId; 2]>) {
        for data in lost.into_iter().rev() {
            if let Some([a, b]) = paths {
                let data = data.clone();
                self.outgoing
                    .push_front_on(Some(a), Datagram { data: data.clone() });
                self.outgoing.push_front_on(Some(b), Datagram { data });
            } else {
                self.outgoing.push_front_on(None, Datagram { data });
            }
        }
    }

    pub(super) fn recv(&mut self) -> Option<Bytes> {
        Some(self.incoming.as_mut()?.pop_front()?.data)
    }

    /// Drain up to `out.len()` buffered datagrams into `out`, in arrival order.
    ///
    /// Returns the number of datagrams written into `out` (which may be less than
    /// `out.len()` if fewer are buffered). Remaining datagrams stay queued.
    pub(super) fn recv_many(&mut self, out: &mut [Bytes]) -> usize {
        let Some(incoming) = &mut self.incoming else {
            return 0;
        };
        let n = out.len().min(incoming.len());
        for (i, d) in incoming.drain_front(n).enumerate() {
            out[i] = d.data;
        }
        n
    }
}

pub(super) struct DatagramBuffer {
    /// Unpinned datagrams, which any path may send
    queue: VecDeque<Datagram>,
    /// How many at the head of `queue` go before all others, see [`Datagrams::send_first`]
    first: usize,
    /// Datagrams pinned to one path, see [`Datagrams::send_on`], their payload bytes, and how many
    /// at the head go before the others
    pinned: BTreeMap<PathId, (VecDeque<Datagram>, usize, usize)>,
    /// Datagrams in `queue` and `pinned`
    count: usize,
    payload_bytes: usize,
    /// Limit on [`Self::memory_used`]
    capacity: usize,
}

impl DatagramBuffer {
    fn new(capacity: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            first: 0,
            pinned: BTreeMap::new(),
            count: 0,
            payload_bytes: 0,
            capacity,
        }
    }

    fn push_back(&mut self, datagram: Datagram) {
        self.push_back_on(None, datagram);
    }

    fn push_back_on(&mut self, path: Option<PathId>, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.count += 1;
        match path {
            Some(p) => {
                let e = self.pinned.entry(p).or_default();
                e.1 += datagram.data.len();
                e.0.push_back(datagram)
            }
            None => self.queue.push_back(datagram),
        }
    }

    fn push_first(&mut self, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.count += 1;
        self.queue.insert(self.first, datagram);
        self.first += 1;
    }

    fn push_front_on(&mut self, path: Option<PathId>, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.count += 1;
        match path {
            Some(p) => {
                let e = self.pinned.entry(p).or_default();
                e.1 += datagram.data.len();
                e.0.push_front(datagram);
                e.2 += usize::from(e.2 > 0);
            }
            None => {
                self.queue.push_front(datagram);
                self.first += usize::from(self.first > 0);
            }
        }
    }

    fn taken(&mut self, datagram: Datagram) -> Datagram {
        self.payload_bytes -= datagram.data.len();
        self.count -= 1;
        datagram
    }

    /// The oldest unpinned datagram, else the oldest pinned one
    fn pop_front(&mut self) -> Option<Datagram> {
        let datagram = match self.queue.pop_front() {
            Some(d) => {
                self.first = self.first.saturating_sub(1);
                d
            }
            None => {
                let mut entry = self.pinned.first_entry()?;
                let e = entry.get_mut();
                let d = e.0.pop_front()?;
                e.1 -= d.data.len();
                e.2 = e.2.saturating_sub(1);
                if e.0.is_empty() {
                    entry.remove();
                }
                d
            }
        };
        Some(self.taken(datagram))
    }

    /// Next datagram `path_id` may send: its pinned ones, then unpinned ones if allowed.
    /// The bool tells whether the datagram was pinned.
    fn pop_front_for(&mut self, path_id: PathId, unpinned: bool) -> Option<(bool, Datagram)> {
        if let Some((q, bytes, first)) = self.pinned.get_mut(&path_id)
            && let Some(d) = q.pop_front()
        {
            *bytes -= d.data.len();
            *first = first.saturating_sub(1);
            if q.is_empty() {
                self.pinned.remove(&path_id);
            }
            return Some((true, self.taken(d)));
        }
        if !unpinned {
            return None;
        }
        let d = self.queue.pop_front()?;
        self.first = self.first.saturating_sub(1);
        Some((false, self.taken(d)))
    }

    /// The head unpinned datagram
    pub(super) fn head(&self) -> Option<&Datagram> {
        self.queue.front()
    }

    /// Whether the head unpinned datagram is one of [`Datagrams::send_first`]
    pub(super) fn head_is_first(&self) -> bool {
        self.first > 0
    }

    /// Starts loading the first bytes of the `i`th unpinned datagram into the cache
    pub(super) fn prefetch(&self, i: usize) {
        #[cfg(target_arch = "x86_64")]
        if let Some(d) = self.queue.get(i) {
            use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
            // SAFETY: a prefetch is a hint that never faults, whatever the address.
            unsafe { _mm_prefetch::<_MM_HINT_T0>(d.data.as_ptr().cast()) };
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = i;
    }

    /// Moves the head unpinned datagram to the queue of `path_id`, which then sends it at
    /// its own pace: a path waiting for its pacer does not hold up the datagrams behind.
    pub(super) fn assign_head(&mut self, path_id: PathId) {
        if let Some(d) = self.queue.pop_front() {
            if self.first > 0 {
                self.first -= 1;
                let (q, bytes, first) = self.pinned.entry(path_id).or_default();
                *bytes += d.data.len();
                q.insert(*first, d);
                *first += 1;
                return;
            }
            self.payload_bytes -= d.data.len();
            self.count -= 1;
            self.push_back_on(Some(path_id), d);
        }
    }

    /// Payload bytes queued for `path_id` only
    pub(super) fn pinned_bytes(&self, path_id: PathId) -> usize {
        self.pinned.get(&path_id).map_or(0, |e| e.1)
    }

    /// Takes the datagrams pinned to a path that is gone
    pub(super) fn take_path(&mut self, path_id: PathId) -> impl Iterator<Item = Bytes> + use<> {
        let (gone, bytes, _) = self.pinned.remove(&path_id).unwrap_or_default();
        self.count -= gone.len();
        self.payload_bytes -= bytes;
        gone.into_iter().map(|d| d.data)
    }

    /// Bookkeeping overhead of each queued datagram, counted against the buffer size along with
    /// its payload.
    pub(super) const OVERHEAD: usize = size_of::<Datagram>();

    /// Sets the limit on [`Self::memory_used`]. Datagrams queued beyond it stay queued.
    pub(super) fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
    }

    /// Whether a `len`-byte payload fits once the buffer is empty
    fn fits_when_empty(&self, len: usize) -> bool {
        len.checked_add(Self::OVERHEAD)
            .is_some_and(|total| total <= self.capacity)
    }

    /// Whether a `len`-byte payload can be queued without exceeding the capacity
    fn has_space_for(&self, len: usize) -> bool {
        self.memory_used()
            .checked_add(len)
            .is_some_and(|used| self.fits_when_empty(used))
    }

    /// Largest payload that can be queued without exceeding the capacity
    ///
    /// When non-zero, `has_space_for(len)` holds exactly for `len <= space()`.
    fn space(&self) -> usize {
        self.capacity
            .saturating_sub(self.memory_used())
            .saturating_sub(Self::OVERHEAD)
    }

    /// Drop the oldest datagrams until a `len`-byte payload can be queued, or the buffer is empty
    fn make_space_for(&mut self, len: usize) {
        while !self.has_space_for(len) {
            let Some(prev) = self.pop_front() else {
                break;
            };
            trace!(
                len = prev.data.len(),
                "dropping oldest datagram to make space"
            );
        }
    }

    fn memory_used(&self) -> usize {
        self.payload_bytes
            .saturating_add(self.count.saturating_mul(Self::OVERHEAD))
    }

    /// Whether enough room is free to tell a blocked sender: a quarter of the capacity. Woken
    /// for each datagram sent, a saturated sender refilled the buffer one datagram at a time,
    /// and paths with pacing credit sent each alone: one datagram per UDP send syscall.
    pub(super) fn room_to_unblock(&self) -> bool {
        self.space() >= self.capacity / 4
    }

    /// Whether an unpinned datagram can be sent in a `max_size` packet
    pub(super) fn can_send_1rtt(&self, max_size: usize) -> bool {
        self.queue.front().is_some_and(|x| x.size(true) <= max_size)
    }

    /// Whether a datagram pinned to `path_id` can be sent in a `max_size` packet
    pub(super) fn can_send_pinned(&self, path_id: PathId, max_size: usize) -> bool {
        self.pinned
            .get(&path_id)
            .and_then(|e| e.0.front())
            .is_some_and(|x| x.size(true) <= max_size)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Only used for the incoming buffer, which has no pinned datagrams.
    fn len(&self) -> usize {
        self.queue.len()
    }

    /// Removes and returns the first `n` unpinned datagrams, in arrival order.
    fn drain_front(&mut self, n: usize) -> impl Iterator<Item = Datagram> + '_ {
        let payload_bytes = &mut self.payload_bytes;
        let count = &mut self.count;
        self.queue.drain(..n).inspect(move |datagram| {
            *payload_bytes -= datagram.data.len();
            *count -= 1;
        })
    }

    /// Discards queued datagrams with a payload larger than `max_payload` bytes.
    ///
    /// Returns whether any datagrams were dropped.
    ///
    /// Used to ensure that reductions in MTU don't get us stuck in a state where we have a datagram
    /// queued but can't send it.
    pub(super) fn drop_oversized(&mut self, max_payload: usize) -> bool {
        let mut dropped_any = false;
        let (payload_bytes, count) = (&mut self.payload_bytes, &mut self.count);
        let mut keep = |datagram: &Datagram| {
            let result = datagram.data.len() <= max_payload;
            if !result {
                trace!(
                    "dropping {} byte datagram violating {} byte limit",
                    datagram.data.len(),
                    max_payload
                );
                *payload_bytes -= datagram.data.len();
                *count -= 1;
                dropped_any = true;
            }
            result
        };
        // `send_first` takes none this large, but the path MTU may have shrunk since.
        let kept = |q: &VecDeque<Datagram>, first| {
            let fits = |d: &&Datagram| d.data.len() <= max_payload;
            q.iter().take(first).filter(fits).count()
        };
        self.first = kept(&self.queue, self.first);
        self.queue.retain(&mut keep);
        for (q, bytes, first) in self.pinned.values_mut() {
            *first = kept(q, *first);
            q.retain(&mut keep);
            *bytes = q.iter().map(|d| d.data.len()).sum();
        }
        self.pinned.retain(|_, e| !e.0.is_empty());
        dropped_any
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn make_space_for_accounts_for_new_datagram() {
        // One byte short of fitting both queued datagrams plus the new one with its overhead.
        let mut buffer = DatagramBuffer::new(7 + 2 + 4 + 3 * DatagramBuffer::OVERHEAD - 1);
        buffer.push_back(Datagram {
            data: Bytes::from_static(&[0; 7]),
        });
        buffer.push_back(Datagram {
            data: Bytes::from_static(&[0; 2]),
        });

        buffer.make_space_for(4);

        assert_eq!(buffer.queue.len(), 1);
        assert_eq!(buffer.queue[0].data.len(), 2);
        assert_eq!(buffer.payload_bytes, 2);
    }

    #[test]
    fn make_space_for_handles_overflowing_capacity_check() {
        let mut buffer = DatagramBuffer::new(usize::MAX);
        buffer.queue.push_back(Datagram {
            data: Bytes::from_static(&[0]),
        });
        buffer.payload_bytes = usize::MAX - 1;
        buffer.count = 1;

        buffer.make_space_for(2);

        assert!(buffer.is_empty());
        assert_eq!(buffer.payload_bytes, usize::MAX - 2);
    }

    #[test]
    fn empty_frame_flood_limit() {
        let window = 100;
        let mut state = DatagramState::new(&TransportConfig {
            datagram_receive_buffer_size: Some(window),
            ..TransportConfig::default()
        });
        let datagram = Datagram { data: Bytes::new() };
        loop {
            let initial_count = state.incoming.as_ref().unwrap().len();
            state.received(datagram.clone()).unwrap();
            let count = state.incoming.as_ref().unwrap().len();
            assert!(count * DatagramBuffer::OVERHEAD <= window);
            if count == initial_count {
                // Datagrams are getting dropped
                break;
            }
        }
    }

    #[test]
    fn advertised_frame_size_fits_receive_buffer() {
        for window in [
            0,
            1,
            DatagramBuffer::OVERHEAD - 1,
            DatagramBuffer::OVERHEAD,
            200,
        ] {
            let buffer = DatagramBuffer::new(window);
            let Some(frame_size) = max_datagram_frame_size(window) else {
                assert!(!buffer.fits_when_empty(0));
                continue;
            };
            // The shortest frame header is one byte, leaving the rest for payload.
            let max_payload = frame_size - 1;
            assert!(buffer.fits_when_empty(max_payload));
            assert!(!buffer.fits_when_empty(max_payload + 1));
        }
    }

    #[test]
    fn pmtu_cleanup_preserves_datagrams_at_the_limit() {
        let mut state = DatagramState::new(&TransportConfig::default());
        let valid = Bytes::from_static(b"max-size");
        state.outgoing.push_back(Datagram {
            data: valid.clone(),
        });
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(b"oversized"),
        });
        assert!(state.outgoing.drop_oversized(valid.len()));
        assert_eq!(state.outgoing.pop_front().unwrap().data, valid);
        assert!(state.outgoing.is_empty());
    }

    /// First ones keep their order, ahead of the rest, in the shared queue and on a path.
    #[test]
    fn first_datagrams_go_ahead_in_order() {
        let d = |n| Datagram {
            data: Bytes::from(alloc::vec![0; n]),
        };
        let a = PathId::ZERO;
        let mut buf = DatagramBuffer::new(1 << 16);
        buf.push_back(d(100));
        buf.assign_head(a);
        buf.push_back(d(101));
        for n in [1, 2, 50] {
            buf.push_first(d(n));
        }
        buf.assign_head(a);
        // A resent datagram goes to the head, and the next first one still behind the others.
        buf.push_front_on(None, d(3));
        buf.push_first(d(4));
        assert!(!buf.drop_oversized(200));
        for _ in 0..4 {
            buf.assign_head(a);
        }
        buf.push_back(d(102));
        let left: Vec<_> = core::iter::from_fn(|| buf.pop_front_for(a, true))
            .map(|(_, d)| d.data.len())
            .collect();
        assert_eq!(left, [1, 3, 2, 50, 4, 100, 101, 102]);
        assert!(buf.is_empty() && buf.memory_used() == 0 && buf.first == 0);
        // One dropped for its size no longer counts.
        for n in [50, 1] {
            buf.push_first(d(n));
        }
        buf.push_back(d(2));
        assert!(buf.drop_oversized(10));
        assert_eq!((buf.first, buf.queue.len()), (1, 2));
    }

    #[test]
    fn assigned_datagrams_count_per_path() {
        let d = |n| Datagram {
            data: Bytes::from(alloc::vec![0; n]),
        };
        let (a, b) = (PathId::ZERO, PathId(1));
        let mut buf = DatagramBuffer::new(1 << 16);
        for n in [3, 5, 7, 11] {
            buf.push_back(d(n));
        }
        buf.assign_head(a);
        buf.assign_head(b);
        buf.assign_head(a);
        assert_eq!((buf.pinned_bytes(a), buf.pinned_bytes(b)), (10, 5));
        // Path a sends its own first, then only its own: the unpinned 11 is not its.
        assert_eq!(buf.pop_front_for(a, false).unwrap().1.data.len(), 3);
        assert_eq!(buf.pinned_bytes(a), 7);
        assert!(buf.drop_oversized(6));
        assert_eq!((buf.pinned_bytes(a), buf.pinned_bytes(b)), (0, 5));
        drop(buf.take_path(b));
        assert_eq!(buf.pinned_bytes(b), 0);
        assert!(buf.is_empty() && buf.memory_used() == 0);
    }
}

/// Errors that can arise when sending a datagram
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SendDatagramError {
    /// The peer does not support receiving datagram frames
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagram support is disabled locally
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can currently accommodate
    ///
    /// Indicates that the path MTU minus overhead or the limit advertised by the peer has been
    /// exceeded.
    #[error("datagram too large")]
    TooLarge,
    /// Send would block
    #[error("datagram send blocked")]
    Blocked(Bytes),
}
