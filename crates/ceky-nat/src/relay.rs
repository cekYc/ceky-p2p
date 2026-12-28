//! Bookkeeping for a node that forwards traffic between two of its peers.
//!
//! ```text
//! Alice ─────► relay ─────► Bob
//!       end-to-end encrypted, the relay only sees who talks to whom
//! ```
//!
//! [`RelayTable`] decides whether a message may be forwarded. It keeps one
//! peer from occupying the relay and forgets circuits nobody uses.

use ceky_crypto::PeerId;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct RelayLimits {
    /// Circuits open at the same time.
    pub max_circuits: usize,
    /// Circuits a single peer may open.
    pub max_circuits_per_peer: usize,
    /// Circuits without traffic for this long are closed.
    pub idle_timeout: Duration,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_circuits: 256,
            max_circuits_per_peer: 32,
            idle_timeout: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RelayRefused {
    #[error("the relay is at capacity")]
    Full,
    #[error("the peer has too many open circuits")]
    TooManyForPeer,
}

/// A circuit, named by who opened it, towards whom, and the opener's own id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Circuit {
    opener: PeerId,
    target: PeerId,
    id: u64,
}

/// Circuits currently forwarded by this node.
#[derive(Debug, Default)]
pub struct RelayTable {
    limits: RelayLimits,
    last_used: HashMap<Circuit, Instant>,
}

impl RelayTable {
    pub fn new(limits: RelayLimits) -> Self {
        Self { limits, last_used: HashMap::new() }
    }

    /// Number of open circuits.
    pub fn len(&self) -> usize {
        self.last_used.len()
    }

    pub fn is_empty(&self) -> bool {
        self.last_used.is_empty()
    }

    /// Check and record a message `from` one peer `to` another.
    /// The first message opens the circuit, on behalf of its sender.
    pub fn forward(
        &mut self,
        from: PeerId,
        to: PeerId,
        id: u64,
        now: Instant,
    ) -> Result<(), RelayRefused> {
        let outbound = Circuit { opener: from, target: to, id };
        let inbound = Circuit { opener: to, target: from, id };
        for circuit in [outbound, inbound] {
            if let Some(last_used) = self.last_used.get_mut(&circuit) {
                *last_used = now;
                return Ok(());
            }
        }

        if self.last_used.len() >= self.limits.max_circuits {
            return Err(RelayRefused::Full);
        }
        let opened = self.last_used.keys().filter(|c| c.opener == from).count();
        if opened >= self.limits.max_circuits_per_peer {
            return Err(RelayRefused::TooManyForPeer);
        }
        self.last_used.insert(outbound, now);
        Ok(())
    }

    /// Close a circuit, whichever of the two peers opened it.
    pub fn close(&mut self, a: PeerId, b: PeerId, id: u64) {
        self.last_used.remove(&Circuit { opener: a, target: b, id });
        self.last_used.remove(&Circuit { opener: b, target: a, id });
    }

    /// Close every circuit of a peer that left.
    /// Returns the other end and id of each, so they can be told.
    pub fn close_all(&mut self, peer: PeerId) -> Vec<(PeerId, u64)> {
        self.last_used
            .extract_if(|c, _| c.opener == peer || c.target == peer)
            .map(|(c, _)| (if c.opener == peer { c.target } else { c.opener }, c.id))
            .collect()
    }

    /// Drop circuits that have been idle for too long.
    pub fn expire(&mut self, now: Instant) {
        let timeout = self.limits.idle_timeout;
        self.last_used.retain(|_, last_used| now.duration_since(*last_used) < timeout);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(byte: u8) -> PeerId {
        PeerId::from_bytes([byte; 32])
    }

    #[test]
    fn one_circuit_serves_both_directions() {
        let mut table = RelayTable::default();
        let now = Instant::now();
        table.forward(peer(1), peer(2), 7, now).unwrap();
        table.forward(peer(2), peer(1), 7, now).unwrap();
        assert_eq!(table.len(), 1);
        table.close(peer(2), peer(1), 7);
        assert!(table.is_empty());
    }

    #[test]
    fn limits_apply_to_the_opener_only() {
        let limits =
            RelayLimits { max_circuits: 3, max_circuits_per_peer: 2, ..Default::default() };
        let mut table = RelayTable::new(limits);
        let now = Instant::now();
        table.forward(peer(1), peer(2), 1, now).unwrap();
        table.forward(peer(1), peer(2), 2, now).unwrap();
        assert_eq!(table.forward(peer(1), peer(3), 3, now), Err(RelayRefused::TooManyForPeer));
        // Existing circuits keep working, and the target may open its own.
        table.forward(peer(1), peer(2), 2, now).unwrap();
        table.forward(peer(2), peer(1), 9, now).unwrap();
        assert_eq!(table.forward(peer(3), peer(1), 1, now), Err(RelayRefused::Full));
    }

    #[test]
    fn departed_peers_and_idle_circuits_are_removed() {
        let mut table = RelayTable::default();
        let start = Instant::now();
        table.forward(peer(1), peer(2), 1, start).unwrap();
        table.forward(peer(3), peer(1), 2, start).unwrap();
        table.forward(peer(2), peer(3), 3, start).unwrap();

        let mut closed = table.close_all(peer(1));
        closed.sort();
        assert_eq!(closed, [(peer(2), 1), (peer(3), 2)]);

        table.expire(start + Duration::from_secs(60));
        assert_eq!(table.len(), 1);
        table.expire(start + Duration::from_secs(600));
        assert!(table.is_empty());
    }
}
