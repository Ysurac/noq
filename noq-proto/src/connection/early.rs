//! Decryption of 1-RTT packets by the endpoint, before they reach their connection
//!
//! The connection shares its current 1-RTT remote keys; the endpoint removes header
//! protection and decrypts with them where it receives, which an application can run on
//! another thread than the connection's. The connection only keeps what it would have
//! decrypted with the same key and packet number itself.

use alloc::sync::Arc;
use core::fmt;
use std::sync::Mutex;

use crate::{
    FxHashMap, PathId, RESET_TOKEN_SIZE,
    crypto::{HeaderKey, PacketKey},
    packet::Packet,
    shared::{ConnectionEventInner, DatagramConnectionEvent, EarlyDatagramEvent},
};

/// The keys a connection shares with its endpoint
#[derive(Default)]
pub(crate) struct EarlyKeys(Mutex<Inner>);

#[derive(Default)]
struct Inner {
    /// Remote 1-RTT header key, packet key of the current phase, and that phase
    keys: Option<(Arc<dyn HeaderKey>, Arc<dyn PacketKey>, bool)>,
    /// Largest packet number decrypted here or by the connection, per path, to expand the next
    /// ones against
    largest: FxHashMap<PathId, u64>,
}

/// A packet the endpoint decrypted (`ok`) or failed to
pub(crate) struct Opened {
    pub(crate) number: u64,
    pub(crate) key: Arc<dyn PacketKey>,
    pub(crate) ok: bool,
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("number", &self.number)
            .field("ok", &self.ok)
            .finish()
    }
}

impl fmt::Debug for EarlyKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EarlyKeys")
    }
}

impl EarlyKeys {
    /// Shares new keys, after the handshake or a key update
    pub(super) fn set(&self, header: Arc<dyn HeaderKey>, packet: Arc<dyn PacketKey>, phase: bool) {
        self.0.lock().unwrap().keys = Some((header, packet, phase));
    }

    /// Records a packet the connection decrypted itself, such as the first of a new key phase
    ///
    /// The peer shortens its packet numbers by what was acknowledged. Unless all of that is known
    /// here, they expand wrongly, and every packet is lost until the peer sent 127 more.
    pub(super) fn decrypted(&self, path_id: PathId, number: u64) {
        self.0.lock().unwrap().record(path_id, number);
    }

    /// The largest packet number known here on `path_id`
    #[cfg(test)]
    pub(crate) fn largest(&self, path_id: PathId) -> Option<u64> {
        self.0.lock().unwrap().largest.get(&path_id).copied()
    }

    /// Decrypts the datagram's packet if it is a lone 1-RTT packet of the current key phase;
    /// gives the event back unchanged if it is not 1-RTT or there are no keys yet.
    pub(crate) fn open(&self, event: DatagramConnectionEvent) -> ConnectionEventInner {
        if event.first_decode.has_long_header() || event.remaining.is_some() {
            return ConnectionEventInner::Datagram(event);
        }
        let mut inner = self.0.lock().unwrap();
        let Some((header, key, phase)) = inner.keys.clone() else {
            return ConnectionEventInner::Datagram(event);
        };
        let data = event.first_decode.data();
        let len = data.len();
        // Kept for the stateless reset check, which the payload's decryption may overwrite
        let tail = (len >= RESET_TOKEN_SIZE + 5)
            .then(|| data[len - RESET_TOKEN_SIZE..].try_into().unwrap());
        let packet = match event.first_decode.finish(Some(&*header)) {
            Ok(mut packet) => {
                let opened = (packet.header.key_phase() == phase)
                    .then(|| inner.open(event.path_id, &mut packet, key))
                    .flatten();
                Some((packet, opened))
            }
            Err(_) => None,
        };
        ConnectionEventInner::EarlyDatagram(EarlyDatagramEvent {
            now: event.now,
            network_path: event.network_path,
            path_id: event.path_id,
            ecn: event.ecn,
            len,
            packet,
            tail,
        })
    }
}

impl Inner {
    fn open(
        &mut self,
        path_id: PathId,
        packet: &mut Packet,
        key: Arc<dyn PacketKey>,
    ) -> Option<Opened> {
        let expected = self.largest.get(&path_id).map_or(0, |n| n + 1);
        let number = packet.header.number()?.expand(expected);
        let ok = key
            .decrypt(path_id, number, &packet.header_data, &mut packet.payload)
            .is_ok();
        if ok {
            // Authenticated, so the number is the peer's: a forged packet cannot move it
            self.record(path_id, number);
        }
        Some(Opened { number, key, ok })
    }

    fn record(&mut self, path_id: PathId, number: u64) {
        let largest = self.largest.entry(path_id).or_insert(number);
        *largest = (*largest).max(number);
    }
}
