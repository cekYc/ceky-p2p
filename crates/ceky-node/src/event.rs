//! What a node reports to the application.

use bytes::Bytes;
use ceky_crypto::PeerId;
use ceky_nat::NatInfo;
use ceky_transfer::TransferEvent;
use std::fmt;
use std::net::SocketAddr;

/// How traffic to a peer travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    Direct {
        addr: SocketAddr,
    },
    /// Forwarded by another node, which cannot read it.
    Relayed {
        via: PeerId,
    },
}

impl Path {
    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct { .. })
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct { addr } => write!(f, "{addr}"),
            Self::Relayed { via } => write!(f, "via {}", via.short()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEvent {
    /// A peer is now reachable. Its identity has been verified.
    PeerConnected {
        peer: PeerId,
        path: Path,
    },
    /// The same peer is now reached differently, e.g. directly instead of
    /// through a relay.
    PathChanged {
        peer: PeerId,
        path: Path,
    },
    PeerDisconnected {
        peer: PeerId,
    },
    /// A message arrived. Call [`acknowledge`](crate::NodeHandle::acknowledge)
    /// once it is safely stored, otherwise the sender assumes it got lost.
    ///
    /// Delivery is *at least once*: a sender that misses the acknowledgement
    /// may send the message again.
    Message {
        peer: PeerId,
        id: u64,
        body: Bytes,
    },
    Transfer(TransferEvent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    pub peer: PeerId,
    pub path: Path,
}

/// Snapshot of a running node.
#[derive(Debug, Clone)]
pub struct NodeStats {
    pub peers: Vec<PeerInfo>,
    /// Nodes in the routing table, connected or not.
    pub known_nodes: usize,
    /// Circuits this node forwards for others.
    pub relayed_circuits: usize,
    /// `None` until detection finished, or if it failed.
    pub nat: Option<NatInfo>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}
