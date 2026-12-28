//! [`Core`]: the state of a node and the rules that change it.
//!
//! The core runs in a single task and never waits for the network, so its
//! state needs no locks and one slow peer cannot hold up the others.

use crate::address::{Scope, scope};
use crate::circuit::{CircuitWire, relay_message};
use crate::client::{Command, NewLink, Reply, Target};
use crate::connect::{Connector, Expect, LINK_QUEUE};
use crate::error::NodeError;
use crate::event::{NodeEvent, NodeStats, Path, PeerInfo};
use crate::link::{LinkEvent, LinkId, Message, Role};
use bytes::Bytes;
use ceky_crypto::PeerId;
use ceky_dht::routing::K;
use ceky_dht::{Candidate, RoutingTable};
use ceky_nat::{NatInfo, RelayTable};
use ceky_protocol::message::{Data, DataAck, FindNode, FindNodeResp, NodeEntry};
use ceky_protocol::message::{Relay, RelayBody, RelayLeg};
use ceky_protocol::{DecodeError, Frame, FrameCodec, MessageType};
use ceky_transfer::{Output, TransferManager};
use rand::Rng;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// How often due work is checked.
const TICK: Duration = Duration::from_millis(500);

/// How long the receiving application has to acknowledge a message.
const ACK_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 15 });

/// A replaced link stays open this long, so that what is under way arrives.
const RETIRE_AFTER: Duration = Duration::from_secs(5);

/// Links opened only for a lookup are closed when unused for this long…
const TRANSIENT_IDLE: Duration = Duration::from_secs(60);

/// …except to this many nodes closest to us, which form our neighbourhood.
const NEIGHBOURS: usize = 4;

/// Pause between announcing ourselves in the neighbourhood.
const REJOIN_INTERVAL: Duration = Duration::from_secs(300);

/// Longest pause between two attempts to reach a tracked peer or seed.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Circuits other peers may have opened to us at the same time.
const MAX_CIRCUITS: usize = 128;

struct ActiveLink {
    peer: PeerId,
    path: Path,
    /// The peer's process, see `Hello::instance`.
    instance: u64,
    opened_by_us: bool,
    sequence: u64,
    transient: bool,
    /// The peer forwards traffic for others.
    relays: bool,
    outgoing: mpsc::Sender<Message>,
    cancel: tokio_util::sync::CancellationToken,
    last_used: Instant,
    /// Set once a better link to the same peer exists.
    retire_at: Option<Instant>,
}

/// A message waiting for its acknowledgement.
struct Unacknowledged {
    link: LinkId,
    message: Message,
    deadline: Instant,
    reply: Reply<Result<(), NodeError>>,
}

/// Retry state of a [`Target`].
struct Pursuit {
    hints: Vec<SocketAddr>,
    /// Who answered at a seed address.
    peer: Option<PeerId>,
    attempts: u32,
    next: Instant,
    running: bool,
}

/// A circuit that ends at this node: relay, remote peer, circuit id.
type CircuitKey = (PeerId, PeerId, u64);

pub(crate) struct Core {
    connector: Connector,
    own_id: PeerId,
    events: mpsc::Sender<NodeEvent>,

    next_link: u64,
    links: HashMap<LinkId, ActiveLink>,
    /// Best link of every connected peer.
    peers: HashMap<PeerId, LinkId>,
    pursuits: HashMap<Target, Pursuit>,
    unacknowledged: HashMap<(PeerId, u64), Unacknowledged>,

    routing: RoutingTable,
    queries: HashMap<u64, (PeerId, Reply<Vec<NodeEntry>>)>,
    next_rejoin: Option<Instant>,

    circuits: HashMap<CircuitKey, mpsc::Sender<Frame>>,
    relay: RelayTable,

    transfers: TransferManager,
    transfer_output: mpsc::UnboundedReceiver<Output>,
    nat: Option<NatInfo>,
}

impl Core {
    pub fn new(connector: Connector, events: mpsc::Sender<NodeEvent>) -> Self {
        let shared = connector.client.shared.clone();
        let (transfers, transfer_output) = TransferManager::new(shared.config.download_dir.clone());
        let mut core = Self {
            own_id: shared.peer_id(),
            connector,
            events,
            next_link: 0,
            links: HashMap::new(),
            peers: HashMap::new(),
            pursuits: HashMap::new(),
            unacknowledged: HashMap::new(),
            routing: RoutingTable::new(shared.peer_id()),
            queries: HashMap::new(),
            next_rejoin: None,
            circuits: HashMap::new(),
            relay: RelayTable::default(),
            transfers,
            transfer_output,
            nat: None,
        };
        for &seed in &shared.config.seeds {
            core.pursue(Target::Seed(seed), vec![]);
        }
        core
    }

    pub async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut link_events: mpsc::Receiver<LinkEvent>,
    ) {
        let shutdown = self.connector.client.shared.shutdown.clone();
        let mut tick = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                Some(command) = commands.recv() => self.on_command(command),
                Some(event) = link_events.recv() => match event {
                    LinkEvent::Received(link, message) => self.on_message(link, message),
                    LinkEvent::Closed(link, reason) => {
                        debug!(%reason, "link closed");
                        self.remove_link(link);
                    }
                },
                Some(output) = self.transfer_output.recv() => match output {
                    Output::Send { peer, msg_type, payload } => {
                        self.send_to(peer, Message { msg_type, payload });
                    }
                    Output::Event(event) => self.emit(NodeEvent::Transfer(event)),
                },
                _ = tick.tick() => self.on_tick(Instant::now()),
            }
        }
    }

    fn emit(&self, event: NodeEvent) {
        if self.events.try_send(event).is_err() {
            // Messages stay unacknowledged and will be sent again.
            warn!("the application does not read its events, dropping one");
        }
    }

    // ------------------------------------------------------------ commands

    fn on_command(&mut self, command: Command) {
        match command {
            Command::Track(address, reply) => {
                self.pursue(Target::Peer(address.peer_id), address.addrs);
                let _ = reply.send(());
            }
            Command::Untrack(peer, reply) => {
                self.pursuits.remove(&Target::Peer(peer));
                let _ = reply.send(());
            }
            Command::AddSeed(addr, reply) => {
                self.pursue(Target::Seed(addr), vec![]);
                let _ = reply.send(());
            }
            Command::RemoveSeed(addr, reply) => {
                self.pursuits.remove(&Target::Seed(addr));
                let _ = reply.send(());
            }
            Command::Send { peer, body, reply } => self.send_data(peer, body, reply),
            Command::Acknowledge { peer, id, reply } => {
                let payload = DataAck { id }.encode();
                self.send_to(peer, Message { msg_type: MessageType::DataAck, payload });
                let _ = reply.send(());
            }
            Command::SendFile { peer, path, reply } => {
                let result = if self.peers.contains_key(&peer) {
                    Ok(self.transfers.send_file(peer, path))
                } else {
                    Err(NodeError::NotConnected)
                };
                let _ = reply.send(result);
            }
            Command::AcceptFile { peer, id, reply } => {
                let _ = reply.send(self.transfers.accept(peer, id));
            }
            Command::CancelFile { peer, id, reply } => {
                let _ = reply.send(self.transfers.cancel(peer, id));
            }
            Command::Stats(reply) => {
                let _ = reply.send(self.stats());
            }
            Command::AddLink(link, reply) => {
                let _ = reply.send(self.add_link(link));
            }
            Command::Locate(peer, reply) => {
                let addr = self.routing.get(&peer).map(|info| info.addr);
                let _ = reply.send((self.peers.contains_key(&peer), addr));
            }
            Command::Closest(target, reply) => {
                let mut peers: Vec<_> = self.peers.keys().copied().collect();
                peers.sort_by_key(|peer| peer.xor_distance(&target));
                peers.truncate(K);
                let to_candidate = |peer_id| Candidate { peer_id, addr: None };
                let _ = reply.send(peers.into_iter().map(to_candidate).collect());
            }
            Command::FindNode { peer, target, reply } => {
                let query = rand::random();
                let payload = FindNode { query, target: *target.as_bytes() }.encode();
                // Dropping the reply tells the caller that the query failed.
                if self.send_to(peer, Message { msg_type: MessageType::FindNode, payload }) {
                    self.queries.insert(query, (peer, reply));
                }
            }
            Command::OpenCircuit { via, remote, reply } => {
                let _ = reply.send(self.open_circuit(via, remote));
            }
            Command::Attempted { target, result } => self.on_attempted(target, result),
            Command::NatDetected(info) => self.nat = Some(info),
        }
    }

    fn stats(&self) -> NodeStats {
        let counters = &self.connector.client.shared.counters;
        let mut peers: Vec<_> = self
            .peers
            .iter()
            .map(|(&peer, link)| PeerInfo { peer, path: self.links[link].path })
            .collect();
        peers.sort_by_key(|info| info.peer);
        NodeStats {
            peers,
            known_nodes: self.routing.total_peers(),
            relayed_circuits: self.relay.len(),
            nat: self.nat,
            bytes_sent: counters.sent.load(Relaxed),
            bytes_received: counters.received.load(Relaxed),
        }
    }

    // --------------------------------------------------------------- links

    fn add_link(&mut self, new: NewLink) -> Result<LinkId, NodeError> {
        if self.links.len() >= self.connector.client.shared.config.max_connections {
            return Err(NodeError::TooManyConnections);
        }
        let peer = new.peer;

        // The peer has restarted, so its older links are dead even if we have
        // not noticed yet.
        let stale: Vec<_> = self
            .links
            .iter()
            .filter(|(_, l)| l.peer == peer && l.instance != new.hello.instance)
            .map(|(&id, _)| id)
            .collect();
        for id in stale {
            self.remove_link(id);
        }

        // The port the connection came from is temporary. What others can dial
        // is the port the peer says it listens on.
        let path = match new.path {
            Path::Direct { addr } => {
                let ip = addr.ip().to_canonical();
                let port = if new.opened_by_us { addr.port() } else { new.hello.listen_port };
                Path::Direct { addr: SocketAddr::new(ip, port) }
            }
            relayed => relayed,
        };
        if let Path::Direct { addr } = path {
            // Fails if the bucket is full of working nodes, which is fine.
            let _ = self.routing.insert(peer, addr);
            self.routing.mark_active(&peer, new.handshake);
        }

        self.next_link += 1;
        let id = LinkId(self.next_link);
        let link = ActiveLink {
            peer,
            path,
            instance: new.hello.instance,
            opened_by_us: new.opened_by_us,
            sequence: new.sequence,
            transient: new.transient,
            relays: new.hello.relay,
            outgoing: new.outgoing,
            cancel: new.cancel,
            last_used: Instant::now(),
            retire_at: None,
        };
        info!(peer = %peer.short(), %path, "connected");
        self.links.insert(id, link);
        self.choose_link(peer);

        // Somebody new to ask: look for everyone we are still missing.
        if path.is_direct() {
            let now = Instant::now();
            for pursuit in self.pursuits.values_mut().filter(|p| !p.running) {
                (pursuit.attempts, pursuit.next) = (0, now);
            }
            self.next_rejoin.get_or_insert(now + Duration::from_secs(2));
        }
        Ok(id)
    }

    /// Pick the best link to a peer and announce what changed.
    ///
    /// Both sides have to pick the same link, or each would retire the one the
    /// other wants to keep. The ranking therefore only uses facts known to
    /// both: direct before relayed, then who opened it, then the latest.
    fn choose_link(&mut self, peer: PeerId) {
        let own_id = self.own_id;
        let best = self
            .links
            .iter()
            .filter(|(_, link)| link.peer == peer)
            .max_by_key(|(_, link)| {
                let opener = if link.opened_by_us { own_id } else { peer };
                (link.path.is_direct(), opener, link.sequence)
            })
            .map(|(&id, link)| (id, link.path));

        let previous = match best {
            Some((id, _)) => self.peers.insert(peer, id),
            None => self.peers.remove(&peer),
        };
        match (previous, best) {
            (None, Some((_, path))) => self.emit(NodeEvent::PeerConnected { peer, path }),
            (Some(_), None) => {
                self.transfers.peer_disconnected(peer);
                self.emit(NodeEvent::PeerDisconnected { peer });
            }
            (Some(old), Some((new, path))) if old != new => {
                // The old link is gone from the map if that is why we are here.
                if self.links.get(&old).map(|link| link.path) != Some(path) {
                    self.emit(NodeEvent::PathChanged { peer, path });
                }
            }
            _ => {}
        }

        let retire = Instant::now() + RETIRE_AFTER;
        for (id, link) in self.links.iter_mut().filter(|(_, link)| link.peer == peer) {
            let is_best = best.is_some_and(|(best, _)| best == *id);
            link.retire_at = if is_best { None } else { link.retire_at.or(Some(retire)) };
        }
    }

    fn remove_link(&mut self, id: LinkId) {
        let Some(link) = self.links.remove(&id) else { return };
        link.cancel.cancel();
        let peer = link.peer;
        if link.path.is_direct() && self.direct_link(peer).is_none() {
            // Everything that ran through or from this peer is cut off.
            self.circuits.retain(|(via, ..), _| *via != peer);
            for (other, circuit) in self.relay.close_all(peer) {
                self.send_relay(other, RelayLeg::FromRelay, peer, circuit, RelayBody::Close);
            }
        }
        self.choose_link(peer);
        self.resend_from(id, peer);

        if !self.peers.contains_key(&peer) {
            info!(peer = %peer.short(), "disconnected");
            self.queries.retain(|_, (asked, _)| *asked != peer);
            // Reconnect soon, but give a restarting peer a moment.
            let next = Instant::now() + jitter(Duration::from_secs(1));
            for (target, pursuit) in &mut self.pursuits {
                if *target == Target::Peer(peer) || pursuit.peer == Some(peer) {
                    (pursuit.attempts, pursuit.next) = (0, next);
                }
            }
        }
    }

    /// Send over the best link of a peer. Returns whether that was possible.
    fn send_to(&mut self, peer: PeerId, message: Message) -> bool {
        self.peers.get(&peer).copied().is_some_and(|link| self.send_over(link, message))
    }

    fn send_over(&mut self, id: LinkId, message: Message) -> bool {
        let Some(link) = self.links.get_mut(&id) else { return false };
        let counts_as_use =
            !matches!(message.msg_type, MessageType::FindNode | MessageType::FindNodeResp);
        if counts_as_use {
            link.last_used = Instant::now();
        }
        match link.outgoing.try_send(message) {
            Ok(()) => true,
            Err(e) => {
                if matches!(e, mpsc::error::TrySendError::Full(_)) {
                    warn!(peer = %link.peer.short(), "peer does not keep up, closing the link");
                }
                link.cancel.cancel();
                false
            }
        }
    }

    fn direct_link(&self, peer: PeerId) -> Option<LinkId> {
        // Direct links outrank relayed ones, so only the best one matters.
        let id = *self.peers.get(&peer)?;
        self.links.get(&id)?.path.is_direct().then_some(id)
    }

    // ------------------------------------------------------------ messages

    fn on_message(&mut self, id: LinkId, message: Message) {
        // Messages may still arrive from a link that was just removed.
        let Some(link) = self.links.get_mut(&id) else { return };
        let peer = link.peer;
        if !matches!(message.msg_type, MessageType::FindNode | MessageType::FindNodeResp) {
            link.last_used = Instant::now();
        }
        let msg_type = message.msg_type;
        if let Err(e) = self.handle_message(id, peer, message) {
            warn!(peer = %peer.short(), %msg_type, error = %e, "malformed message, closing the link");
            self.remove_link(id);
        }
    }

    fn handle_message(
        &mut self,
        id: LinkId,
        peer: PeerId,
        Message { msg_type, payload }: Message,
    ) -> Result<(), DecodeError> {
        match msg_type {
            MessageType::Data => {
                let Data { id, body } = Data::decode(payload)?;
                self.emit(NodeEvent::Message { peer, id, body });
            }
            MessageType::DataAck => {
                let DataAck { id } = DataAck::decode(payload)?;
                if let Some(message) = self.unacknowledged.remove(&(peer, id)) {
                    let _ = message.reply.send(Ok(()));
                }
            }
            MessageType::FindNode => {
                let query = FindNode::decode(payload)?;
                let nodes = self.closest_nodes(id, peer, PeerId::from_bytes(query.target));
                let payload = FindNodeResp { query: query.query, nodes }.encode();
                self.send_over(id, Message { msg_type: MessageType::FindNodeResp, payload });
            }
            MessageType::FindNodeResp => {
                let answer = FindNodeResp::decode(payload)?;
                // Only the peer that was asked may answer.
                if self.queries.get(&answer.query).is_some_and(|(asked, _)| *asked == peer)
                    && let Some((_, reply)) = self.queries.remove(&answer.query)
                {
                    let _ = reply.send(answer.nodes);
                }
            }
            MessageType::Relay => self.on_relay(id, peer, Relay::decode(payload)?),
            _ => self.transfers.handle(peer, msg_type, payload)?,
        }
        Ok(())
    }

    fn send_data(&mut self, peer: PeerId, body: Bytes, reply: Reply<Result<(), NodeError>>) {
        let id = rand::random();
        let message = Message { msg_type: MessageType::Data, payload: Data { id, body }.encode() };
        let Some(&link) = self.peers.get(&peer) else {
            let _ = reply.send(Err(NodeError::NotConnected));
            return;
        };
        if !self.send_over(link, message.clone()) {
            let _ = reply.send(Err(NodeError::NotConnected));
            return;
        }
        let deadline = Instant::now() + ACK_TIMEOUT;
        self.unacknowledged.insert((peer, id), Unacknowledged { link, message, deadline, reply });
    }

    /// Move the unacknowledged messages of a closed link to the peer's
    /// remaining link, or report them as undelivered.
    fn resend_from(&mut self, closed: LinkId, peer: PeerId) {
        let pending: Vec<_> =
            self.unacknowledged.extract_if(|_, message| message.link == closed).collect();
        for (key, mut message) in pending {
            match self.peers.get(&peer).copied() {
                Some(link) if self.send_over(link, message.message.clone()) => {
                    message.link = link;
                    self.unacknowledged.insert(key, message);
                }
                _ => {
                    let _ = message.reply.send(Err(NodeError::NotConnected));
                }
            }
        }
    }

    /// Answer to a FindNode query: connected and known nodes near the target.
    fn closest_nodes(&self, link: LinkId, asker: PeerId, target: PeerId) -> Vec<NodeEntry> {
        // An address is only useful to somebody who can reach that network.
        let asker_scope = match self.links.get(&link).map(|link| link.path) {
            Some(Path::Direct { addr }) => scope(addr.ip()),
            _ => Scope::Internet,
        };
        let shareable = |addr: SocketAddr| {
            (addr.port() != 0 && scope(addr.ip()) >= asker_scope).then_some(addr)
        };
        let relaying = self.connector.client.shared.config.relay;

        let mut nodes: HashMap<PeerId, NodeEntry> = HashMap::new();
        for info in self.routing.find_closest(&target, K) {
            let id = *info.peer_id.as_bytes();
            let addr = shareable(info.addr);
            nodes.insert(info.peer_id, NodeEntry { id, addr, relayable: false });
        }
        for (&peer, link) in &self.peers {
            if let Path::Direct { addr } = self.links[link].path {
                let addr = shareable(addr);
                let entry = NodeEntry { id: *peer.as_bytes(), addr, relayable: relaying };
                nodes.insert(peer, entry);
            }
        }
        nodes.remove(&asker);

        let mut nodes: Vec<_> =
            nodes.into_iter().filter(|(_, node)| node.addr.is_some() || node.relayable).collect();
        nodes.sort_by_key(|(peer, _)| peer.xor_distance(&target));
        nodes.truncate(K);
        nodes.into_iter().map(|(_, node)| node).collect()
    }

    // ------------------------------------------------------------ relaying

    fn send_relay(
        &mut self,
        to: PeerId,
        leg: RelayLeg,
        peer: PeerId,
        circuit: u64,
        body: RelayBody,
    ) -> bool {
        let Some(link) = self.direct_link(to) else { return false };
        // Forwarded traffic must not be able to fill the link and get a
        // well-behaved peer disconnected, so it may only use half the queue.
        let forwarded = matches!(body, RelayBody::Frame(_)) && leg == RelayLeg::FromRelay;
        if forwarded && self.links[&link].outgoing.capacity() < LINK_QUEUE / 2 {
            return false;
        }
        self.send_over(link, relay_message(leg, peer, circuit, body))
    }

    fn on_relay(&mut self, link: LinkId, from: PeerId, message: Relay) {
        let other = PeerId::from_bytes(message.peer);
        let circuit = message.circuit;
        match message.leg {
            RelayLeg::ToRelay => self.forward(from, other, circuit, message.body),
            RelayLeg::FromRelay => self.on_circuit(link, from, other, circuit, message.body),
        }
    }

    /// We are the relay: pass a message on to its destination.
    fn forward(&mut self, from: PeerId, to: PeerId, circuit: u64, body: RelayBody) {
        if body == RelayBody::Close {
            self.relay.close(from, to, circuit);
            self.send_relay(to, RelayLeg::FromRelay, from, circuit, body);
            return;
        }
        let allowed = self.connector.client.shared.config.relay
            && match self.relay.forward(from, to, circuit, Instant::now()) {
                Ok(()) => true,
                Err(reason) => {
                    debug!(from = %from.short(), %reason, "not relaying");
                    false
                }
            };
        if !allowed || !self.send_relay(to, RelayLeg::FromRelay, from, circuit, body) {
            self.relay.close(from, to, circuit);
            self.send_relay(from, RelayLeg::FromRelay, to, circuit, RelayBody::Close);
        }
    }

    /// We are the destination: hand a message to the connection it belongs to.
    fn on_circuit(
        &mut self,
        link: LinkId,
        via: PeerId,
        remote: PeerId,
        circuit: u64,
        body: RelayBody,
    ) {
        let key = (via, remote, circuit);
        let RelayBody::Frame(bytes) = body else {
            self.circuits.remove(&key);
            return;
        };
        let Ok(frame) = FrameCodec::decode_exact(bytes) else {
            self.circuits.remove(&key);
            return;
        };
        if !self.circuits.contains_key(&key) {
            // The first handshake message opens a circuit.
            if frame.msg_type != MessageType::Handshake || self.circuits.len() >= MAX_CIRCUITS {
                self.send_relay(via, RelayLeg::ToRelay, remote, circuit, RelayBody::Close);
                return;
            }
            let Some(relay) = self.links.get(&link) else { return };
            let (wire, feed) = CircuitWire::new(remote, circuit, relay.outgoing.clone());
            self.circuits.insert(key, feed);
            let connector = self.connector.clone();
            self.connector.client.shared.tasks.spawn(async move {
                let expect = Expect { peer: Some(remote), transient: false };
                let path = Path::Relayed { via };
                if let Err(e) = connector.establish(wire, Role::Responder, path, expect).await {
                    debug!(via = %via.short(), error = %e, "incoming circuit failed");
                }
            });
        }
        // If the queue is full or closed, dropping our end closes the circuit.
        if self.circuits[&key].try_send(frame).is_err() {
            self.circuits.remove(&key);
        }
    }

    fn open_circuit(&mut self, via: PeerId, remote: PeerId) -> Option<CircuitWire> {
        let link = self.links.get(&self.direct_link(via)?).filter(|link| link.relays)?;
        let circuit = rand::random();
        let (wire, feed) = CircuitWire::new(remote, circuit, link.outgoing.clone());
        self.circuits.insert((via, remote, circuit), feed);
        Some(wire)
    }

    // ------------------------------------------------- staying connected

    fn pursue(&mut self, target: Target, hints: Vec<SocketAddr>) {
        let now = Instant::now();
        let pursuit = self.pursuits.entry(target).or_insert(Pursuit {
            hints: vec![],
            peer: None,
            attempts: 0,
            next: now,
            running: false,
        });
        pursuit.next = now;
        for hint in hints {
            if !pursuit.hints.contains(&hint) {
                pursuit.hints.push(hint);
            }
        }
        self.start_attempts(now);
    }

    fn start_attempts(&mut self, now: Instant) {
        for (&target, pursuit) in &mut self.pursuits {
            let peer = match target {
                Target::Peer(peer) => Some(peer),
                Target::Seed(_) => pursuit.peer,
            };
            let connected = peer.is_some_and(|peer| self.peers.contains_key(&peer));
            if connected || pursuit.running || now < pursuit.next {
                continue;
            }
            pursuit.running = true;
            let attempt = self.connector.clone().attempt(target, pursuit.hints.clone());
            self.connector.client.shared.tasks.spawn(attempt);
        }
    }

    fn on_attempted(&mut self, target: Target, result: Result<PeerId, NodeError>) {
        // It may have been removed in the meantime.
        let Some(pursuit) = self.pursuits.get_mut(&target) else { return };
        pursuit.running = false;
        match result {
            Ok(peer) => {
                pursuit.peer = Some(peer);
                pursuit.attempts = 0;
            }
            Err(NodeError::IsSelf) => {
                warn!(?target, "this address leads back to ourselves, ignoring it");
                self.pursuits.remove(&target);
            }
            Err(e) => {
                let backoff = Duration::from_secs(2 << pursuit.attempts.min(5)).min(MAX_BACKOFF);
                debug!(?target, error = %e, ?backoff, "could not connect");
                pursuit.attempts += 1;
                pursuit.next = Instant::now() + jitter(backoff);
                if let Target::Peer(peer) = target {
                    self.routing.mark_suspect(&peer);
                }
            }
        }
    }

    fn on_tick(&mut self, now: Instant) {
        self.start_attempts(now);
        self.close_unneeded_links(now);
        self.relay.expire(now);
        self.circuits.retain(|_, feed| !feed.is_closed());
        self.queries.retain(|_, (_, reply)| !reply.is_closed());

        for (_, message) in self.unacknowledged.extract_if(|_, message| now >= message.deadline) {
            let _ = message.reply.send(Err(NodeError::NotAcknowledged));
        }

        if self.next_rejoin.is_some_and(|at| now >= at) && !self.peers.is_empty() {
            self.next_rejoin = Some(now + REJOIN_INTERVAL);
            let connector = self.connector.clone();
            self.connector.client.shared.tasks.spawn(async move {
                connector.join_neighbourhood().await;
            });
        }
    }

    fn close_unneeded_links(&mut self, now: Instant) {
        let mut idle: Vec<_> = self
            .links
            .iter()
            .filter(|(_, link)| {
                link.transient && !self.pursuits.contains_key(&Target::Peer(link.peer))
            })
            .map(|(&id, link)| (link.peer.xor_distance(&self.own_id), id, link.last_used))
            .collect();
        idle.sort();
        let idle = idle
            .into_iter()
            .skip(NEIGHBOURS)
            .filter(|(_, _, last_used)| now.duration_since(*last_used) > TRANSIENT_IDLE)
            .map(|(_, id, _)| id);
        let retired = self
            .links
            .iter()
            .filter(|(_, link)| link.retire_at.is_some_and(|at| now >= at))
            .map(|(&id, _)| id);
        let unneeded: Vec<_> = idle.chain(retired).collect();
        for id in unneeded {
            self.remove_link(id);
        }
    }
}

/// Spread retries, so nodes that lost each other do not retry in lockstep.
fn jitter(duration: Duration) -> Duration {
    duration.mul_f64(rand::thread_rng().gen_range(0.75..1.25))
}
