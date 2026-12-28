//! Follows the node's events for the dashboard and the API.

use ceky_node::{Direction, NodeEvent, NodeHandle, PeerId, TransferEvent, TransferId};
use ceky_telemetry::{PeerRow, Snapshot, TransferRow};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::info;

type Transfers = BTreeMap<(PeerId, [u8; 16]), TransferRow>;

pub struct Monitor {
    pub node: NodeHandle,
    events: broadcast::Sender<Value>,
    transfers: Mutex<Transfers>,
}

impl Monitor {
    pub fn new(node: NodeHandle) -> Self {
        Self { node, events: broadcast::channel(1024).0, transfers: Mutex::default() }
    }

    /// Events as JSON, for the API.
    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.events.subscribe()
    }

    pub fn transfers(&self) -> Vec<(String, TransferRow)> {
        let transfers = self.transfers.lock().unwrap_or_else(PoisonError::into_inner);
        transfers.iter().map(|((_, id), row)| (TransferId(*id).to_string(), row.clone())).collect()
    }

    pub async fn run(self: Arc<Self>, mut events: mpsc::Receiver<NodeEvent>) {
        while let Some(event) = events.recv().await {
            if let NodeEvent::Transfer(event) = &event {
                self.on_transfer(event);
            }
            let received = self.events.send(to_json(&event)).is_ok();
            // Only confirm messages that some API client has actually taken.
            if let NodeEvent::Message { peer, id, .. } = event {
                if received {
                    let _ = self.node.acknowledge(peer, id).await;
                } else {
                    info!(peer = %peer.short(), "message ignored, no API client is listening");
                }
            }
        }
    }

    fn on_transfer(&self, event: &TransferEvent) {
        let mut transfers = self.transfers.lock().unwrap_or_else(PoisonError::into_inner);
        match event {
            TransferEvent::Offered { peer, id, name, size } => {
                let row = TransferRow { name: name.clone(), sending: false, done: 0, total: *size };
                transfers.insert((*peer, id.0), row);
            }
            TransferEvent::Progress { peer, id, direction, done, total } => {
                let row = transfers.entry((*peer, id.0)).or_insert_with(|| TransferRow {
                    name: id.to_string(),
                    sending: *direction == Direction::Outgoing,
                    done: 0,
                    total: *total,
                });
                row.done = *done;
            }
            TransferEvent::Completed { peer, id, .. } | TransferEvent::Failed { peer, id, .. } => {
                transfers.remove(&(*peer, id.0));
            }
        }
    }

    /// Publish a fresh snapshot every second until `stop` is cancelled.
    pub fn watch(self: &Arc<Self>, stop: CancellationToken) -> watch::Receiver<Snapshot> {
        let (snapshots, receiver) = watch::channel(Snapshot::default());
        let monitor = self.clone();
        tokio::spawn(async move {
            while !stop.is_cancelled() {
                if let Some(snapshot) = monitor.snapshot().await {
                    snapshots.send_replace(snapshot);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        receiver
    }

    async fn snapshot(&self) -> Option<Snapshot> {
        let stats = self.node.stats().await.ok()?;
        let to_row = |info: &ceky_node::PeerInfo| PeerRow {
            peer: info.peer.short(),
            path: info.path.to_string(),
        };
        Some(Snapshot {
            peer_id: self.node.peer_id().to_string(),
            listen: self.node.listen_addr().to_string(),
            nat: match stats.nat {
                Some(nat) => format!("{} ({})", nat.nat_type, nat.external.ip()),
                None => "NAT not detected".into(),
            },
            peers: stats.peers.iter().map(to_row).collect(),
            known_nodes: stats.known_nodes,
            relayed_circuits: stats.relayed_circuits,
            transfers: self.transfers().into_iter().map(|(_, row)| row).collect(),
            bytes_sent: stats.bytes_sent,
            bytes_received: stats.bytes_received,
        })
    }
}

fn to_json(event: &NodeEvent) -> Value {
    match event {
        NodeEvent::PeerConnected { peer, path } => json!({
            "event": "peer_connected", "peer": peer.to_string(), "path": path.to_string(),
        }),
        NodeEvent::PathChanged { peer, path } => json!({
            "event": "path_changed", "peer": peer.to_string(), "path": path.to_string(),
        }),
        NodeEvent::PeerDisconnected { peer } => json!({
            "event": "peer_disconnected", "peer": peer.to_string(),
        }),
        NodeEvent::Message { peer, id, body } => json!({
            "event": "message_received", "peer": peer.to_string(), "id": id.to_string(),
            "message": String::from_utf8_lossy(body),
        }),
        NodeEvent::Transfer(event) => transfer_to_json(event),
    }
}

fn transfer_to_json(event: &TransferEvent) -> Value {
    let direction = |direction: &Direction| match direction {
        Direction::Outgoing => "outgoing",
        Direction::Incoming => "incoming",
    };
    match event {
        TransferEvent::Offered { peer, id, name, size } => json!({
            "event": "file_offer_received", "peer": peer.to_string(), "id": id.to_string(),
            "file_name": name, "total_size": size,
        }),
        TransferEvent::Progress { peer, id, direction: d, done, total } => json!({
            "event": "transfer_progress", "peer": peer.to_string(), "id": id.to_string(),
            "direction": direction(d), "done": done, "total": total,
        }),
        TransferEvent::Completed { peer, id, direction: d, path } => json!({
            "event": "transfer_completed", "peer": peer.to_string(), "id": id.to_string(),
            "direction": direction(d), "path": path.to_string_lossy(),
        }),
        TransferEvent::Failed { peer, id, direction: d, reason } => json!({
            "event": "transfer_failed", "peer": peer.to_string(), "id": id.to_string(),
            "direction": direction(d), "reason": reason.to_string(),
        }),
    }
}
