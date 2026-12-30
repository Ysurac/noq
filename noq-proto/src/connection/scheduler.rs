//! Application-chosen path for each unpinned datagram, see
//! [`Connection::set_datagram_scheduler`](super::Connection::set_datagram_scheduler).

use core::fmt::Debug;
use core::time::Duration;

use crate::{Instant, PathId, PathStatus};

/// Picks the path that sends each unpinned datagram
///
/// Called once per datagram when it reaches the head of the queue, with every path of the
/// connection. A path builds a packet only when it has room in its congestion window, so a
/// scheduler that picks among paths with [`PathView::can_send`] decides per packet with a
/// window check, like xquic's schedulers. A pick that cannot send leaves the datagram
/// queued until that path can, or until a later call picks again. `None` leaves it queued.
///
/// The path status is not applied to unpinned datagrams once a scheduler is set: skipping
/// [`PathStatus::Backup`] paths is the scheduler's choice.
pub trait DatagramScheduler: Send + Sync + Debug + 'static {
    /// Picks a path for `datagram`, the payload of the DATAGRAM frame
    fn pick(&mut self, now: Instant, paths: &[PathView], datagram: &[u8]) -> Option<PathId>;

    /// Whether a lost datagram may go again on two available paths of noq's choice (see
    /// [`Connection::set_datagram_resend`](crate::Connection::set_datagram_resend)), rather than
    /// once on the path picked here
    fn resend_twice(&self) -> bool {
        false
    }
}

/// Copies of unacked stream data sent on another path than the one that carried them,
/// xquic's reinjection, see
/// [`Connection::set_reinjection`](super::Connection::set_reinjection)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reinjection {
    /// Data still unacked max(min(`srtt_factor` × the lowest smoothed RTT, `hard`), `lower`)
    /// after it was sent
    Deadline {
        /// Multiple of the lowest smoothed RTT of the validated paths
        srtt_factor: f64,
        /// Upper clamp of the deadline
        hard: Duration,
        /// Lower clamp of the deadline
        lower: Duration,
    },
    /// All unacked data, once there is nothing else to send
    Idle,
}

/// What a [`DatagramScheduler`] knows of a path
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct PathView {
    /// The path
    pub id: PathId,
    /// Our status for the path
    pub status: PathStatus,
    /// The status the peer set for the path, if it set one
    pub remote_status: Option<PathStatus>,
    /// Validated, not abandoned, with a connection ID of the peer
    pub usable: bool,
    /// Usable, with room for a full-size packet in the congestion window
    pub can_send: bool,
    /// Smoothed RTT
    pub rtt: Duration,
    /// Minimum RTT seen
    pub min_rtt: Duration,
    /// Whether the RTT is still the initial guess
    pub rtt_sampled: bool,
    /// Congestion window, in bytes
    pub cwnd: u64,
    /// Bytes in flight
    pub in_flight: u64,
    /// Bytes of datagrams assigned to the path and not sent yet
    pub queued: u64,
    /// Consecutive probe timeouts
    pub pto_count: u32,
    /// Congestion controller's bandwidth estimate, in bits per second
    pub bandwidth_estimate: Option<u64>,
    /// Whether the congestion controller is still in Startup, its estimate still growing
    pub startup: bool,
    /// QUIC bytes sent on the path, ACK-only packets excluded
    pub sent_bytes: u64,
    /// Bytes declared lost
    pub lost_bytes: u64,
    /// Packets sent
    pub sent_packets: u64,
    /// Packets declared lost
    pub lost_packets: u64,
    /// Whether the path sent everything it had last time it was polled
    pub app_limited: bool,
}
