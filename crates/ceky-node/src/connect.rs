//! Establishing connections: dialing, looking peers up, relaying.

use crate::client::{Client, Command, NewLink, Target};
use crate::error::NodeError;
use crate::event::Path;
use crate::link::{Link, LinkEvent, Role, Wire};
use ceky_crypto::PeerId;
use ceky_dht::{Candidate, IterativeLookup};
use futures::future::{BoxFuture, FutureExt, join_all, select_ok};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tracing::debug;

const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// Direct connections get this much of a head start over relayed ones.
const RELAY_DELAY: Duration = Duration::from_millis(700);

/// Messages a link may have queued before its peer counts as stuck.
pub(crate) const LINK_QUEUE: usize = 1024;

/// Creates links and hands them to the core.
#[derive(Clone)]
pub(crate) struct Connector {
    pub client: Client,
    pub link_events: mpsc::Sender<LinkEvent>,
}

/// Who may answer when we open a connection.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Expect {
    pub peer: Option<PeerId>,
    /// See [`NewLink::transient`].
    pub transient: bool,
}

/// What a lookup found out about its target.
#[derive(Debug, Default)]
struct Found {
    addrs: Vec<SocketAddr>,
    /// Connected peers willing to relay to the target.
    relays: Vec<PeerId>,
}

impl Connector {
    /// Run the handshake over `wire` and hand the link to the core.
    pub async fn establish<W: Wire>(
        &self,
        wire: W,
        role: Role,
        path: Path,
        expect: Expect,
    ) -> Result<PeerId, NodeError> {
        let shared = &self.client.shared;
        let ours = shared.hello();
        let started = Instant::now();
        let link = timeout(HANDSHAKE_TIMEOUT, Link::handshake(wire, &shared.identity, role, &ours))
            .await
            .map_err(|_| NodeError::Handshake("timed out".into()))?
            .map_err(|e| NodeError::Handshake(e.to_string()))?;

        let peer = link.peer_id();
        if peer == shared.peer_id() {
            return Err(NodeError::IsSelf);
        }
        if expect.peer.is_some_and(|expected| expected != peer) {
            return Err(NodeError::UnexpectedPeer);
        }

        let (outgoing, queue) = mpsc::channel(LINK_QUEUE);
        let cancel = shared.shutdown.child_token();
        let opened_by_us = role == Role::Initiator;
        let new = NewLink {
            peer,
            path,
            sequence: if opened_by_us { ours.sequence } else { link.hello.sequence },
            hello: link.hello.clone(),
            opened_by_us,
            transient: expect.transient,
            handshake: started.elapsed(),
            outgoing,
            cancel: cancel.clone(),
        };

        // From here on the link lives in its own task, so that cancelling the
        // caller cannot leave the core with a link nobody runs.
        let (done, added) = oneshot::channel();
        let this = self.clone();
        shared.tasks.spawn(async move {
            let id = match this.client.call(|reply| Command::AddLink(new, reply)).await {
                Ok(Ok(id)) => id,
                Ok(Err(e)) | Err(e) => {
                    let _ = done.send(Err(e));
                    return;
                }
            };
            let _ = done.send(Ok(()));
            let config = &this.client.shared.config;
            let counters = this.client.shared.counters.clone();
            let reason = link
                .run(id, queue, this.link_events.clone(), cancel, config.keepalive, counters)
                .await;
            let _ = this.link_events.send(LinkEvent::Closed(id, reason)).await;
        });
        added.await.map_err(|_| NodeError::Stopped)??;
        Ok(peer)
    }

    /// Open a direct connection.
    pub async fn dial(&self, addr: SocketAddr, expect: Expect) -> Result<PeerId, NodeError> {
        let wire = ceky_transport::connect(addr, DIAL_TIMEOUT).await?;
        self.establish(wire, Role::Initiator, Path::Direct { addr }, expect).await
    }

    /// Open a connection through a peer we are both connected to.
    async fn dial_relayed(&self, via: PeerId, remote: PeerId) -> Result<PeerId, NodeError> {
        let wire = self
            .client
            .call(|reply| Command::OpenCircuit { via, remote, reply })
            .await?
            .ok_or(NodeError::Unreachable)?;
        let expect = Expect { peer: Some(remote), transient: false };
        self.establish(wire, Role::Initiator, Path::Relayed { via }, expect).await
    }

    /// Connect to a peer by whatever means work. `hints` are addresses it may
    /// be reachable at.
    pub async fn reach(&self, peer: PeerId, hints: &[SocketAddr]) -> Result<PeerId, NodeError> {
        if peer == self.client.shared.peer_id() {
            return Err(NodeError::IsSelf);
        }
        let (connected, last_addr) = self.client.call(|reply| Command::Locate(peer, reply)).await?;
        if connected {
            return Ok(peer);
        }

        let mut addrs = hints.to_vec();
        addrs.extend(last_addr);
        addrs.sort();
        addrs.dedup();

        // Try what we know and ask the network at the same time.
        first_success([
            self.dial_any(peer, addrs.clone()).boxed(),
            self.find_and_dial(peer, addrs).boxed(),
        ])
        .await
    }

    /// Dial all addresses at once and keep the first that answers as `peer`.
    async fn dial_any(&self, peer: PeerId, addrs: Vec<SocketAddr>) -> Result<PeerId, NodeError> {
        let expect = Expect { peer: Some(peer), transient: false };
        first_success(addrs.into_iter().map(|addr| self.dial(addr, expect).boxed())).await
    }

    async fn find_and_dial(
        &self,
        peer: PeerId,
        already_tried: Vec<SocketAddr>,
    ) -> Result<PeerId, NodeError> {
        let mut found = self.lookup(peer).await?;
        found.addrs.retain(|addr| !already_tried.contains(addr));
        let relayed = async {
            sleep(RELAY_DELAY).await;
            for via in found.relays {
                match self.dial_relayed(via, peer).await {
                    Ok(peer) => return Ok(peer),
                    Err(e) => debug!(via = %via.short(), error = %e, "relay attempt failed"),
                }
            }
            Err(NodeError::Unreachable)
        };
        first_success([self.dial_any(peer, found.addrs).boxed(), relayed.boxed()]).await
    }

    /// Iteratively ask the network for `target`, until somebody connected to
    /// it is found or the nodes closest to it have been asked.
    ///
    /// Looking up our own id introduces us to our neighbourhood, which is
    /// where others will search for us.
    async fn lookup(&self, target: PeerId) -> Result<Found, NodeError> {
        let own_id = self.client.shared.peer_id();
        let mut lookup = IterativeLookup::new(target);
        let mut found = Found::default();
        for candidate in self.client.call(|reply| Command::Closest(target, reply)).await? {
            lookup.add(candidate);
        }

        loop {
            let batch = lookup.next_batch();
            if batch.is_empty() || !found.relays.is_empty() {
                return Ok(found);
            }
            let answers = join_all(batch.iter().map(|&node| self.ask(node, target))).await;
            for (node, answer) in batch.iter().zip(answers) {
                let Some(entries) = answer else {
                    lookup.remove(&node.peer_id);
                    continue;
                };
                for entry in entries {
                    let peer_id = PeerId::from_bytes(entry.id);
                    if peer_id == target && target != own_id {
                        found.addrs.extend(entry.addr);
                        if entry.relayable {
                            found.relays.push(node.peer_id);
                        }
                    } else if peer_id != own_id {
                        lookup.add(Candidate { peer_id, addr: entry.addr });
                    }
                }
            }
        }
    }

    /// Send one node a FindNode query, connecting to it first if necessary.
    async fn ask(
        &self,
        node: Candidate,
        target: PeerId,
    ) -> Option<Vec<ceky_protocol::message::NodeEntry>> {
        let peer = node.peer_id;
        let (connected, _) = self.client.call(|reply| Command::Locate(peer, reply)).await.ok()?;
        if !connected {
            let expect = Expect { peer: Some(peer), transient: true };
            timeout(QUERY_TIMEOUT, self.dial(node.addr?, expect)).await.ok()?.ok()?;
        }
        let query = self.client.call(|reply| Command::FindNode { peer, target, reply });
        timeout(QUERY_TIMEOUT, query).await.ok()?.ok()
    }

    /// Make ourselves known around our own id.
    pub async fn join_neighbourhood(&self) {
        let own_id = self.client.shared.peer_id();
        if let Err(e) = self.lookup(own_id).await {
            debug!(error = %e, "self lookup failed");
        }
    }

    /// One attempt to connect to something we want to stay connected to.
    pub async fn attempt(self, target: Target, hints: Vec<SocketAddr>) {
        let result = match target {
            Target::Seed(addr) => self.dial(addr, Expect { peer: None, transient: false }).await,
            Target::Peer(peer) => self.reach(peer, &hints).await,
        };
        self.client.notify(Command::Attempted { target, result }).await;
    }
}

/// Run all attempts at once. The first success wins and cancels the others.
async fn first_success<'a>(
    attempts: impl IntoIterator<Item = BoxFuture<'a, Result<PeerId, NodeError>>>,
) -> Result<PeerId, NodeError> {
    let attempts: Vec<_> = attempts.into_iter().collect();
    if attempts.is_empty() {
        return Err(NodeError::Unreachable);
    }
    select_ok(attempts).await.map(|(peer, _)| peer).map_err(|_| NodeError::Unreachable)
}
