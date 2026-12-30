//! Seals and sends a connection's transmits on threads of their own
//! ([`TransportConfig::send_thread`](crate::TransportConfig::send_thread)): encryption and
//! `sendmsg` are a third of a busy connection's task, and run beside it there.
//!
//! With several paths, each has a lane, a queue and its thread, so its packets stay in order. The
//! kernel picks a network card's transmit queue by the sending CPU: from one thread all the paths
//! shared one, and a VPS's virtio card moved no more than 95000 packets/s through each. Lane 0
//! serves a connection with a single path; the spawner may keep the others on separate CPUs.

use std::{
    array,
    collections::VecDeque,
    io, mem,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    thread::{self, Thread},
};

use crate::{runtime::UdpSender, udp_transmit};

/// Bytes a connection may have queued for its thread at most: 1.7 ms at 5 Gbit/s, so the
/// queue does not add to what the congestion controllers see as the path's delay. On slower
/// paths the limit is the connection's datagram buffer (see [`max_bytes`]).
const MAX_BYTES: usize = 1 << 20;
/// Spare buffers kept for the connection to write its next transmits in
const SPARE_BUFFERS: usize = 64;
/// Lanes of a connection at most: 0, and 4 to share between paths
const LANES: usize = 5;
/// Paths remembered with their lane
const MAX_ROUTES: usize = 64;

/// What `conn` may have queued for its thread. What is queued goes out in order: at 110 Mbit/s
/// 1 MB is 75 ms, and on a router whose CPUs are busy a ping waited behind it.
fn max_bytes(conn: &mut proto::Connection) -> usize {
    conn.datagrams().send_buffer_capacity().min(MAX_BYTES)
}

/// The connection's end of its send threads; dropping it ends them once the queues are sent.
pub(crate) struct SendThread {
    q: Arc<Queue>,
    routes: Routes,
    /// Lanes that have their thread: the first ones
    started: usize,
    /// To start further lanes with
    spare_sender: Option<Pin<Box<dyn UdpSender>>>,
}

/// Which lane each path uses.
struct Routes {
    /// Destination and source address of the paths seen
    seen: Vec<(SocketAddr, Option<IpAddr>)>,
}

impl Routes {
    fn lane(&mut self, t: &proto::Transmit, lanes: usize) -> usize {
        let key = (t.destination, t.src_ip);
        // A path's first packets go before its source address is known.
        let i = (self.seen.iter())
            .position(|s| s.0 == key.0 && (s.1 == key.1 || s.1.is_none() || key.1.is_none()));
        if let (Some(i), Some(_)) = (i, key.1) {
            self.seen[i] = key;
        }
        let i = i.unwrap_or_else(|| {
            // A peer that keeps changing its address: start over.
            if self.seen.len() == MAX_ROUTES {
                self.seen.clear();
            }
            self.seen.push(key);
            self.seen.len() - 1
        });
        match self.seen.len() {
            1 => 0,
            _ if lanes == 1 => 0,
            _ => 1 + i % (lanes - 1),
        }
    }
}

/// One or two CPUs have none to spare for further threads.
fn max_lanes() -> usize {
    match thread::available_parallelism().map_or(1, NonZeroUsize::get) {
        0..=2 => 1,
        n => (n + 1).min(LANES),
    }
}

struct Queue {
    jobs: Mutex<Jobs>,
    /// Lanes in use at most, counted by the first thread: the connection's own may be pinned
    /// to one CPU
    lanes: AtomicUsize,
    /// One per lane
    ready: [Condvar; LANES],
    max_segments: AtomicUsize,
}

#[derive(Default)]
struct Jobs {
    /// One per lane
    queues: [VecDeque<Job>; LANES],
    /// Bytes queued or being sent, all lanes
    bytes: usize,
    /// ... at most, see [`max_bytes`]
    max: usize,
    spare: Vec<(Vec<u8>, proto::Seals)>,
    /// The connection's task, waiting for room
    driver: Option<Waker>,
    /// The socket each lane sends through from now on (a rebind)
    senders: [Option<Pin<Box<dyn UdpSender>>>; LANES],
    error: Option<io::Error>,
    closed: bool,
}

struct Job {
    t: proto::Transmit,
    buf: Vec<u8>,
    seals: proto::Seals,
}

impl SendThread {
    pub(crate) fn new(spawn: &proto::SendSpawner, sender: Pin<Box<dyn UdpSender>>) -> Self {
        let q = Arc::new(Queue {
            jobs: Mutex::default(),
            lanes: AtomicUsize::new(1),
            ready: array::from_fn(|_| Condvar::new()),
            max_segments: AtomicUsize::new(sender.max_transmit_segments().get()),
        });
        let spare_sender = sender.try_clone();
        let mut this = Self {
            q,
            routes: Routes { seen: Vec::new() },
            started: 0,
            spare_sender,
        };
        this.start(spawn, sender);
        this
    }

    /// Starts the thread of the next lane.
    fn start(&mut self, spawn: &proto::SendSpawner, sender: Pin<Box<dyn UdpSender>>) {
        let (q, lane) = (self.q.clone(), self.started);
        spawn(lane, Box::new(move || run(&q, lane, sender)));
        self.started += 1;
    }

    /// The lane for `t`, with its thread running.
    fn lane(&mut self, t: &proto::Transmit, conn: &proto::Connection) -> usize {
        let lanes = self.q.lanes.load(Ordering::Relaxed);
        let lane = self.routes.lane(t, lanes);
        while self.started <= lane {
            let sender = self.spare_sender.as_ref().and_then(|s| s.try_clone());
            let (Some(sender), Some(spawn)) = (sender, conn.send_thread()) else {
                return 0;
            };
            self.start(spawn, sender);
        }
        lane
    }

    pub(crate) fn max_transmit_segments(&self) -> NonZeroUsize {
        NonZeroUsize::new(self.q.max_segments.load(Ordering::Relaxed)).unwrap_or(NonZeroUsize::MIN)
    }

    pub(crate) fn rebind(&mut self, sender: Pin<Box<dyn UdpSender>>) {
        self.spare_sender = sender.try_clone();
        let mut j = self.q.jobs.lock().unwrap();
        for s in &mut j.senders[1..self.started] {
            *s = sender.try_clone();
        }
        j.senders[0] = Some(sender);
    }

    /// Whether there is room for a transmit; if not, `cx` is woken when there is.
    pub(crate) fn room(&self, conn: &mut proto::Connection, cx: &Context<'_>) -> io::Result<bool> {
        let mut j = self.q.jobs.lock().unwrap();
        if let Some(e) = j.error.take() {
            return Err(e);
        }
        j.max = max_bytes(conn);
        Ok(j.has_room(cx))
    }

    /// Queues transmit `t`, which `conn` wrote in `buf`, and gives both spare buffers in
    /// exchange. Returns whether there is room for more, as [`Self::room`].
    pub(crate) fn send(
        &mut self,
        t: proto::Transmit,
        buf: &mut Vec<u8>,
        conn: &mut proto::Connection,
        cx: &Context<'_>,
    ) -> io::Result<bool> {
        let lane = self.lane(&t, conn);
        let mut j = self.q.jobs.lock().unwrap();
        if let Some(e) = j.error.take() {
            return Err(e);
        }
        let (spare, spare_seals) = j.spare.pop().unwrap_or_default();
        let buf = mem::replace(buf, spare);
        let seals = conn.take_seals(spare_seals);
        let idle = j.queues[lane].is_empty();
        j.bytes += t.size;
        j.queues[lane].push_back(Job { t, buf, seals });
        let room = j.has_room(cx);
        drop(j);
        if idle {
            self.q.ready[lane].notify_one();
        }
        Ok(room)
    }
}

impl Jobs {
    fn has_room(&mut self, cx: &Context<'_>) -> bool {
        let room = self.bytes < self.max;
        if !room {
            self.driver = Some(cx.waker().clone());
        }
        room
    }
}

impl Drop for SendThread {
    fn drop(&mut self) {
        self.q.jobs.lock().unwrap().closed = true;
        for r in &self.q.ready {
            r.notify_one();
        }
    }
}

fn run(q: &Queue, lane: usize, mut sender: Pin<Box<dyn UdpSender>>) {
    if lane == 0 {
        q.lanes.store(max_lanes(), Ordering::Relaxed);
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut batch = Vec::new();
    let (mut sent, mut error) = (0, None);
    loop {
        let mut j = q.jobs.lock().unwrap();
        j.bytes -= sent;
        for job in batch.drain(..) {
            let Job { mut buf, seals, .. } = job;
            if j.spare.len() < SPARE_BUFFERS {
                buf.clear();
                j.spare.push((buf, seals));
            }
        }
        if error.is_some() {
            j.error = error.take();
        }
        let driver = match j.bytes <= j.max / 2 || j.error.is_some() {
            true => j.driver.take(),
            false => None,
        };
        if let Some(d) = driver {
            drop(j);
            d.wake();
            j = q.jobs.lock().unwrap();
        }
        while j.queues[lane].is_empty() {
            if j.closed {
                return;
            }
            j = q.ready[lane].wait(j).unwrap();
        }
        if let Some(s) = j.senders[lane].take() {
            sender = s;
        }
        batch.extend(j.queues[lane].drain(..));
        drop(j);

        sent = 0;
        for job in &mut batch {
            job.seals.apply(&mut job.buf);
            job.seals.clear();
            let t = udp_transmit(&job.t, &job.buf[..job.t.size]);
            loop {
                match sender.as_mut().poll_send(&t, &mut cx) {
                    Poll::Pending => thread::park(),
                    Poll::Ready(r) => {
                        if let Err(e) = r {
                            error = Some(e);
                        }
                        break;
                    }
                }
            }
            sent += job.t.size;
        }
        q.max_segments
            .store(sender.max_transmit_segments().get(), Ordering::Relaxed);
    }
}

struct Unpark(Thread);

#[cfg(test)]
#[test]
fn a_full_queue_holds_the_connection_back() {
    let cx = Context::from_waker(Waker::noop());
    let mut j = Jobs {
        bytes: 90_000,
        max: 100_000,
        ..Jobs::default()
    };
    assert!(j.has_room(&cx) && j.driver.is_none());
    j.max = 80_000;
    assert!(!j.has_room(&cx) && j.driver.is_some());
}

#[cfg(test)]
#[test]
fn a_path_keeps_its_lane() {
    let mut r = Routes { seen: Vec::new() };
    let mut lane = |port: u16, src: Option<u8>| {
        let t = proto::Transmit {
            destination: ([192, 0, 2, 1], port).into(),
            ecn: None,
            size: 0,
            segment_size: None,
            src_ip: src.map(|i| [127, 0, 0, i].into()),
        };
        r.lane(&t, 3)
    };
    // By the peer's address on a server, by our own on a client
    assert_eq!([lane(1, None), lane(1, Some(1))], [0, 0], "alone");
    assert_eq!([lane(1, None), lane(1, Some(1))], [0, 0], "still alone");
    assert_eq!([lane(2, None), lane(1, Some(1))], [2, 1]);
    assert_eq!([lane(1, Some(2)), lane(1, Some(1))], [1, 1]);
    assert_eq!([lane(2, None), lane(1, Some(2))], [2, 1]);
    for p in 3..200 {
        assert!(lane(p, None) < 3);
    }
}

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}
