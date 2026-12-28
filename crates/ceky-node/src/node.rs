//! Starting a node and the handle to control it.

use crate::address::{PeerAddress, local_addr};
use crate::client::{Client, Command, Shared};
use crate::config::NodeConfig;
use crate::connect::{Connector, Expect};
use crate::core::Core;
use crate::error::NodeError;
use crate::event::{NodeEvent, NodeStats, Path};
use crate::link::{Counters, Role};
use bytes::Bytes;
use ceky_crypto::{Identity, PeerId};
use ceky_nat::StunClient;
use ceky_protocol::transfer::TransferId;
use ceky_transport::FrameListener;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{sleep, timeout};
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};

/// Events the application may leave unread before new ones are dropped.
const EVENT_QUEUE: usize = 4096;

/// Strangers that may be in the middle of a handshake at the same time.
const MAX_PENDING_HANDSHAKES: usize = 64;

/// Start a node. Must be called within a tokio runtime.
///
/// Returns once the node accepts connections. Joining the network continues
/// in the background and is reported through the event channel.
pub async fn start(
    config: NodeConfig,
) -> Result<(NodeHandle, mpsc::Receiver<NodeEvent>), NodeError> {
    let identity = Identity::load_or_create(&config.key_file).map_err(NodeError::Identity)?;
    let listener = FrameListener::bind(config.listen).await?;
    let shutdown = CancellationToken::new();
    let shared = Arc::new(Shared {
        identity: Arc::new(identity),
        listen: listener.local_addr(),
        config,
        instance: rand::random(),
        sequence: AtomicU64::new(0),
        counters: Arc::new(Counters::default()),
        shutdown: shutdown.clone(),
        tasks: TaskTracker::new(),
    });
    info!(peer_id = %shared.peer_id(), listen = %shared.listen, "node started");

    let (commands, command_queue) = mpsc::channel(256);
    let (link_events, link_queue) = mpsc::channel(256);
    let (events, event_queue) = mpsc::channel(EVENT_QUEUE);
    let client = Client { shared: shared.clone(), commands };
    let connector = Connector { client: client.clone(), link_events };

    #[cfg(test)]
    let test_connector = connector.clone();
    let core = Core::new(connector.clone(), events);
    shared.tasks.spawn(core.run(command_queue, link_queue));
    shared.tasks.spawn(accept_connections(listener, connector));
    if shared.config.detect_nat {
        shared.tasks.spawn(detect_nat(client.clone()));
    }

    let handle = NodeHandle {
        client,
        #[cfg(test)]
        connector: test_connector,
        _stop_on_drop: Arc::new(shutdown.drop_guard()),
    };
    Ok((handle, event_queue))
}

async fn accept_connections(listener: FrameListener, connector: Connector) {
    let shared = connector.client.shared.clone();
    let handshakes = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    loop {
        let accepted = tokio::select! {
            () = shared.shutdown.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let (wire, addr) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                // Usually out of file descriptors. Give it time to recover.
                warn!(error = %e, "cannot accept connections");
                sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Ok(permit) = handshakes.clone().try_acquire_owned() else {
            debug!(%addr, "too many pending handshakes, connection refused");
            continue;
        };
        let connector = connector.clone();
        shared.tasks.spawn(async move {
            let path = Path::Direct { addr };
            let expect = Expect { peer: None, transient: false };
            if let Err(e) = connector.establish(wire, Role::Responder, path, expect).await {
                debug!(%addr, error = %e, "incoming connection failed");
            }
            drop(permit);
        });
    }
}

async fn detect_nat(client: Client) {
    let detect = async {
        loop {
            let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
            match ceky_nat::detect(&StunClient::default(), &socket).await {
                Ok(info) => return Ok::<_, std::io::Error>(info),
                Err(e) => debug!(error = %e, "NAT detection failed"),
            }
            sleep(Duration::from_secs(300)).await;
        }
    };
    tokio::select! {
        () = client.shared.shutdown.cancelled() => {}
        Ok(nat) = detect => {
            info!(nat = %nat.nat_type, external = %nat.external, "NAT detected");
            client.notify(Command::NatDetected(nat)).await;
        }
    }
}

/// Controls a running node. Cheap to clone.
///
/// The node stops when [`shutdown`](Self::shutdown) is called or the last
/// handle is dropped.
#[derive(Clone)]
pub struct NodeHandle {
    client: Client,
    #[cfg(test)]
    connector: Connector,
    _stop_on_drop: Arc<DropGuard>,
}

impl NodeHandle {
    #[cfg(test)]
    pub(crate) fn connector(&self) -> &Connector {
        &self.connector
    }

    pub fn peer_id(&self) -> PeerId {
        self.client.shared.peer_id()
    }

    /// The address the node actually listens on.
    pub fn listen_addr(&self) -> SocketAddr {
        self.client.shared.listen
    }

    /// Our own address to share with others: the peer id plus every address
    /// we might be reachable at.
    pub async fn address(&self) -> PeerAddress {
        let listen = self.listen_addr();
        let mut addrs: Vec<_> = local_addr(listen).into_iter().collect();
        // Works if the user forwarded the port, and costs nothing if not.
        if let Ok(NodeStats { nat: Some(nat), .. }) = self.stats().await
            && listen.ip().is_unspecified()
        {
            let external = SocketAddr::new(nat.external.ip(), listen.port());
            if !addrs.contains(&external) {
                addrs.push(external);
            }
        }
        PeerAddress { peer_id: self.peer_id(), addrs }
    }

    /// Stay connected to a peer. The node reconnects by itself, looks the
    /// peer up in the network and uses a relay if there is no direct way.
    pub async fn track(&self, peer: PeerAddress) -> Result<(), NodeError> {
        if peer.peer_id == self.peer_id() {
            return Err(NodeError::IsSelf);
        }
        self.client.call(|reply| Command::Track(peer, reply)).await
    }

    /// Stop reconnecting to a peer. An existing connection stays open.
    pub async fn untrack(&self, peer: PeerId) -> Result<(), NodeError> {
        self.client.call(|reply| Command::Untrack(peer, reply)).await
    }

    /// Join the network through another node, and stay connected to it.
    pub async fn add_seed(&self, addr: SocketAddr) -> Result<(), NodeError> {
        self.client.call(|reply| Command::AddSeed(addr, reply)).await
    }

    pub async fn remove_seed(&self, addr: SocketAddr) -> Result<(), NodeError> {
        self.client.call(|reply| Command::RemoveSeed(addr, reply)).await
    }

    /// Send a message to a connected peer. Returns once its application has
    /// acknowledged it.
    pub async fn send(&self, peer: PeerId, body: Bytes) -> Result<(), NodeError> {
        if body.len() > crate::MAX_MESSAGE_SIZE {
            return Err(NodeError::MessageTooLarge);
        }
        self.client.call(|reply| Command::Send { peer, body, reply }).await?
    }

    /// Confirm a message received as [`NodeEvent::Message`].
    pub async fn acknowledge(&self, peer: PeerId, id: u64) -> Result<(), NodeError> {
        self.client.call(|reply| Command::Acknowledge { peer, id, reply }).await
    }

    /// Offer a file to a connected peer. The outcome is reported through
    /// [`NodeEvent::Transfer`].
    pub async fn send_file(
        &self,
        peer: PeerId,
        path: impl Into<PathBuf>,
    ) -> Result<TransferId, NodeError> {
        let path = path.into();
        if !tokio::fs::metadata(&path).await?.is_file() {
            return Err(std::io::Error::other("not a regular file").into());
        }
        self.client.call(|reply| Command::SendFile { peer, path, reply }).await?
    }

    /// Accept a file offered by a peer.
    pub async fn accept_file(&self, peer: PeerId, id: TransferId) -> Result<(), NodeError> {
        let found = self.client.call(|reply| Command::AcceptFile { peer, id, reply }).await?;
        found.then_some(()).ok_or(NodeError::UnknownTransfer)
    }

    /// Decline an offered file, or stop a running transfer.
    pub async fn cancel_file(&self, peer: PeerId, id: TransferId) -> Result<(), NodeError> {
        let found = self.client.call(|reply| Command::CancelFile { peer, id, reply }).await?;
        found.then_some(()).ok_or(NodeError::UnknownTransfer)
    }

    pub async fn stats(&self) -> Result<NodeStats, NodeError> {
        self.client.call(Command::Stats).await
    }

    /// Say goodbye to all peers and stop.
    pub async fn shutdown(&self) {
        let shared = &self.client.shared;
        shared.shutdown.cancel();
        shared.tasks.close();
        if timeout(Duration::from_secs(2), shared.tasks.wait()).await.is_err() {
            debug!("some tasks did not stop in time");
        }
    }
}
