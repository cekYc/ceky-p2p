//! # ceky-telemetry
//!
//! Terminal dashboard for a cekyP2P node.
//!
//! The node publishes [`Snapshot`]s through a watch channel and
//! [`LogLayer`] forwards `tracing` events. [`run_dashboard`] displays both.

mod dashboard;
mod logger;

pub use dashboard::run_dashboard;
pub use logger::{LogLayer, LogLine};

/// What the dashboard shows. Plain text and numbers, so this crate does not
/// need to know the node's types.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub peer_id: String,
    pub listen: String,
    pub nat: String,
    pub peers: Vec<PeerRow>,
    pub known_nodes: usize,
    pub relayed_circuits: usize,
    pub transfers: Vec<TransferRow>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

#[derive(Debug, Clone)]
pub struct PeerRow {
    pub peer: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct TransferRow {
    pub name: String,
    pub sending: bool,
    pub done: u64,
    pub total: u64,
}
