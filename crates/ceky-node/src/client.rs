//! Internal access to the [`Core`](crate::core::Core) from other tasks.

use crate::circuit::CircuitWire;
use crate::error::NodeError;
use crate::event::{NodeStats, Path};
use crate::link::{Counters, LinkId, Message};
use crate::{NodeConfig, PeerAddress};
use bytes::Bytes;
use ceky_crypto::{Identity, PeerId};
use ceky_dht::Candidate;
use ceky_nat::NatInfo;
use ceky_protocol::message::{Hello, NodeEntry};
use ceky_protocol::transfer::TransferId;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Immutable facts and shared resources of a running node.
pub(crate) struct Shared {
    pub identity: Arc<Identity>,
    pub config: NodeConfig,
    pub listen: SocketAddr,
    pub instance: u64,
    pub sequence: AtomicU64,
    pub counters: Arc<Counters>,
    pub shutdown: CancellationToken,
    pub tasks: TaskTracker,
}

impl Shared {
    pub fn peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    /// Our introduction for a new connection.
    pub fn hello(&self) -> Hello {
        // Based on the clock, so numbers keep growing across restarts.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        self.sequence.fetch_max(now.as_millis() as u64, Relaxed);
        Hello {
            instance: self.instance,
            sequence: self.sequence.fetch_add(1, Relaxed),
            #[cfg(not(test))]
            listen_port: self.listen.port(),
            #[cfg(test)]
            listen_port: if self.config.behind_nat { 0 } else { self.listen.port() },
            relay: self.config.relay,
        }
    }
}

/// A link that is ready to be used by the core.
pub(crate) struct NewLink {
    pub peer: PeerId,
    pub path: Path,
    pub hello: Hello,
    pub opened_by_us: bool,
    /// Sequence number of whichever side opened the connection.
    pub sequence: u64,
    /// Only opened to ask a question, may be closed when idle.
    pub transient: bool,
    /// How long the handshake took, a rough measure of latency.
    pub handshake: Duration,
    pub outgoing: mpsc::Sender<Message>,
    pub cancel: CancellationToken,
}

/// Something the node keeps itself connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Target {
    Seed(SocketAddr),
    Peer(PeerId),
}

pub(crate) type Reply<T> = oneshot::Sender<T>;

pub(crate) enum Command {
    // From the application
    Track(PeerAddress, Reply<()>),
    Untrack(PeerId, Reply<()>),
    AddSeed(SocketAddr, Reply<()>),
    RemoveSeed(SocketAddr, Reply<()>),
    Send {
        peer: PeerId,
        body: Bytes,
        reply: Reply<Result<(), NodeError>>,
    },
    Acknowledge {
        peer: PeerId,
        id: u64,
        reply: Reply<()>,
    },
    SendFile {
        peer: PeerId,
        path: PathBuf,
        reply: Reply<Result<TransferId, NodeError>>,
    },
    AcceptFile {
        peer: PeerId,
        id: TransferId,
        reply: Reply<bool>,
    },
    CancelFile {
        peer: PeerId,
        id: TransferId,
        reply: Reply<bool>,
    },
    Stats(Reply<NodeStats>),

    // From the node's own tasks
    AddLink(NewLink, Reply<Result<LinkId, NodeError>>),
    /// Whether the peer is connected, and otherwise its last known address.
    Locate(PeerId, Reply<(bool, Option<SocketAddr>)>),
    /// Connected peers closest to an id.
    Closest(PeerId, Reply<Vec<Candidate>>),
    FindNode {
        peer: PeerId,
        target: PeerId,
        reply: Reply<Vec<NodeEntry>>,
    },
    OpenCircuit {
        via: PeerId,
        remote: PeerId,
        reply: Reply<Option<CircuitWire>>,
    },
    Attempted {
        target: Target,
        result: Result<PeerId, NodeError>,
    },
    NatDetected(NatInfo),
}

/// Sends commands to the core.
#[derive(Clone)]
pub(crate) struct Client {
    pub shared: Arc<Shared>,
    pub commands: mpsc::Sender<Command>,
}

impl Client {
    /// Send a command and wait for its reply.
    pub async fn call<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Result<T, NodeError> {
        let (reply, response) = oneshot::channel();
        self.commands.send(command(reply)).await.map_err(|_| NodeError::Stopped)?;
        response.await.map_err(|_| NodeError::Stopped)
    }

    pub async fn notify(&self, command: Command) {
        let _ = self.commands.send(command).await;
    }
}
