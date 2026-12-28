//! Iterative Kademlia lookup.
//!
//! [`IterativeLookup`] only decides *whom to ask next*. The caller does the
//! networking and feeds the answers back:
//!
//! ```text
//! while let batch = lookup.next_batch(), !batch.is_empty() {
//!     ask every node in the batch, then lookup.add() what they return
//! }
//! ```

use crate::routing::{ALPHA, K};
use ceky_crypto::PeerId;
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;

/// A node that may be asked during a lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub peer_id: PeerId,
    pub addr: Option<SocketAddr>,
}

/// State of a lookup for the nodes closest to `target`.
pub struct IterativeLookup {
    target: PeerId,
    /// Known nodes, ordered by distance to the target.
    known: BTreeMap<[u8; 32], Candidate>,
    asked: HashSet<PeerId>,
}

impl IterativeLookup {
    pub fn new(target: PeerId) -> Self {
        Self { target, known: BTreeMap::new(), asked: HashSet::new() }
    }

    /// Add a node. The first address reported for a node is kept.
    pub fn add(&mut self, candidate: Candidate) {
        let known =
            self.known.entry(candidate.peer_id.xor_distance(&self.target)).or_insert(candidate);
        known.addr = known.addr.or(candidate.addr);
    }

    /// Forget a node that did not answer, so it no longer counts as close.
    pub fn remove(&mut self, peer_id: &PeerId) {
        self.known.remove(&peer_id.xor_distance(&self.target));
    }

    /// Up to [`ALPHA`] nodes to ask next. Empty once the [`K`] closest known
    /// nodes have all been asked, which means the lookup has converged.
    pub fn next_batch(&mut self) -> Vec<Candidate> {
        let batch: Vec<_> = self
            .known
            .values()
            .take(K)
            .filter(|c| !self.asked.contains(&c.peer_id))
            .take(ALPHA)
            .copied()
            .collect();
        self.asked.extend(batch.iter().map(|c| c.peer_id));
        batch
    }

    /// The closest nodes found so far, nearest first.
    pub fn closest(&self, count: usize) -> Vec<Candidate> {
        self.known.values().take(count).copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(first: u8, second: u8) -> PeerId {
        let mut bytes = [0u8; 32];
        (bytes[0], bytes[1]) = (first, second);
        PeerId::from_bytes(bytes)
    }

    fn node(first: u8, second: u8) -> Candidate {
        Candidate { peer_id: id(first, second), addr: None }
    }

    #[test]
    fn asks_the_closest_nodes_first_and_each_only_once() {
        let mut lookup = IterativeLookup::new(id(0, 0));
        for n in [9, 1, 5, 3, 7] {
            lookup.add(node(n, 0));
            lookup.add(node(n, 0));
        }
        assert_eq!(lookup.next_batch(), [node(1, 0), node(3, 0), node(5, 0)]);
        // A closer node learned in between jumps the queue.
        lookup.add(node(0, 1));
        assert_eq!(lookup.next_batch(), [node(0, 1), node(7, 0), node(9, 0)]);
        assert!(lookup.next_batch().is_empty());
    }

    #[test]
    fn converges_without_asking_the_whole_network() {
        let mut lookup = IterativeLookup::new(id(0, 0));
        (0..200).for_each(|n| lookup.add(node(1, n)));
        let mut asked = 0;
        loop {
            match lookup.next_batch().len() {
                0 => break,
                n => asked += n,
            }
        }
        assert_eq!(asked, K);
    }

    #[test]
    fn failed_nodes_make_room_and_addresses_are_kept() {
        let addr = "10.0.0.1:1".parse().unwrap();
        let mut lookup = IterativeLookup::new(id(0, 0));
        lookup.add(node(1, 0));
        lookup.add(Candidate { addr: Some(addr), ..node(1, 0) });
        lookup.add(node(2, 0));
        assert_eq!(lookup.closest(1)[0].addr, Some(addr));
        lookup.remove(&id(1, 0));
        assert_eq!(lookup.closest(5), [node(2, 0)]);
    }
}
