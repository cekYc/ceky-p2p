//! Whole nodes talking to each other over real sockets.

use crate::connect::Expect;
use crate::*;
use std::net::SocketAddr;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::Receiver;
use tokio::time::{sleep, timeout};

const PATIENCE: Duration = Duration::from_secs(20);

struct TestNode {
    dir: TempDir,
    node: NodeHandle,
    events: Receiver<NodeEvent>,
    config: NodeConfig,
}

impl TestNode {
    async fn start(configure: impl FnOnce(&mut NodeConfig)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = NodeConfig::new(dir.path().join("identity.key"));
        config.listen = "127.0.0.1:0".parse().unwrap();
        config.download_dir = dir.path().join("downloads");
        config.detect_nat = false;
        config.keepalive = Duration::from_secs(1);
        configure(&mut config);
        let (node, events) = start(config.clone()).await.unwrap();
        Self { dir, node, events, config }
    }

    async fn plain() -> Self {
        Self::start(|_| {}).await
    }

    async fn with_seed(seed: &TestNode) -> Self {
        let addr = seed.node.listen_addr();
        Self::start(|config| config.seeds = vec![addr]).await
    }

    async fn behind_nat(seed: &TestNode) -> Self {
        let addr = seed.node.listen_addr();
        Self::start(|config| {
            config.seeds = vec![addr];
            config.behind_nat = true;
        })
        .await
    }

    /// Stop the node and start it again with the same identity.
    async fn restart(self, configure: impl FnOnce(&mut NodeConfig)) -> Self {
        let Self { dir, node, events, mut config } = self;
        node.shutdown().await;
        drop((node, events));
        configure(&mut config);
        let (node, events) = start(config.clone()).await.unwrap();
        Self { dir, node, events, config }
    }

    fn id(&self) -> PeerId {
        self.node.peer_id()
    }

    async fn track(&self, other: &TestNode) {
        self.node.track(other.node.address().await).await.unwrap();
    }

    async fn track_id_only(&self, other: &TestNode) {
        self.node.track(other.id().into()).await.unwrap();
    }

    /// Skip events until `pick` returns something.
    async fn wait<T>(&mut self, mut pick: impl FnMut(NodeEvent) -> Option<T>) -> T {
        timeout(PATIENCE, async {
            loop {
                let event = self.events.recv().await.expect("node stopped");
                if let Some(value) = pick(event) {
                    return value;
                }
            }
        })
        .await
        .expect("expected event did not happen")
    }

    async fn connected_to(&mut self, peer: PeerId) -> Path {
        self.wait(|event| match event {
            NodeEvent::PeerConnected { peer: p, path } if p == peer => Some(path),
            _ => None,
        })
        .await
    }

    /// Receive the next message and acknowledge it.
    async fn receive(&mut self) -> (PeerId, String) {
        let (peer, id, body) = self
            .wait(|event| match event {
                NodeEvent::Message { peer, id, body } => Some((peer, id, body)),
                _ => None,
            })
            .await;
        self.node.acknowledge(peer, id).await.unwrap();
        (peer, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn say(&self, to: PeerId, text: &str) -> Result<(), NodeError> {
        self.node.send(to, text.to_owned().into()).await
    }
}

/// Exchange one message in each direction.
async fn assert_chat(a: &mut TestNode, b: &mut TestNode) {
    let (a_id, b_id) = (a.id(), b.id());
    let (sent, got) = tokio::join!(a.say(b_id, "selam 👋"), b.receive());
    sent.unwrap();
    assert_eq!(got, (a_id, "selam 👋".into()));
    let (sent, got) = tokio::join!(b.say(a_id, "merhaba"), a.receive());
    sent.unwrap();
    assert_eq!(got, (b_id, "merhaba".into()));
}

#[tokio::test]
async fn two_nodes_chat_both_ways() {
    let mut alice = TestNode::plain().await;
    let mut bob = TestNode::plain().await;
    alice.track(&bob).await;

    let path = alice.connected_to(bob.id()).await;
    assert_eq!(path, Path::Direct { addr: bob.node.listen_addr() });
    // Bob sees Alice's permanent address, not the temporary port she called from.
    let path = bob.connected_to(alice.id()).await;
    assert_eq!(path, Path::Direct { addr: alice.node.listen_addr() });
    assert_chat(&mut alice, &mut bob).await;
}

#[tokio::test]
async fn messages_keep_their_order_and_none_get_lost() {
    let mut alice = TestNode::plain().await;
    let mut bob = TestNode::plain().await;
    alice.track(&bob).await;
    alice.connected_to(bob.id()).await;

    let (node, bob_id) = (alice.node.clone(), bob.id());
    let sending = tokio::spawn(async move {
        for i in 0..200 {
            node.send(bob_id, i.to_string().into()).await.unwrap();
        }
        // All at once. The order is up to the scheduler here.
        let burst = (200..700).map(|i| node.send(bob_id, i.to_string().into()));
        futures::future::join_all(burst).await
    });
    for i in 0..200 {
        assert_eq!(bob.receive().await.1, i.to_string());
    }
    let mut burst = Vec::new();
    for _ in 200..700 {
        burst.push(bob.receive().await.1.parse::<u32>().unwrap());
    }
    burst.sort();
    assert_eq!(burst, (200..700).collect::<Vec<_>>());
    assert!(sending.await.unwrap().iter().all(Result::is_ok));
}

#[tokio::test]
async fn a_peer_id_is_enough_to_find_someone() {
    let seed = TestNode::plain().await;
    let mut alice = TestNode::with_seed(&seed).await;
    let mut bob = TestNode::with_seed(&seed).await;
    alice.track_id_only(&bob).await;
    assert!(alice.connected_to(bob.id()).await.is_direct());
    assert_chat(&mut alice, &mut bob).await;
}

#[tokio::test]
async fn lookups_cross_several_nodes() {
    // A chain in which each node only knows the previous one.
    let first = TestNode::plain().await;
    let second = TestNode::with_seed(&first).await;
    let third = TestNode::with_seed(&second).await;
    let mut alice = TestNode::with_seed(&first).await;
    let mut bob = TestNode::with_seed(&third).await;
    alice.track_id_only(&bob).await;
    alice.connected_to(bob.id()).await;
    assert_chat(&mut alice, &mut bob).await;
}

#[tokio::test]
async fn peers_behind_nat_talk_through_a_relay() {
    let seed = TestNode::plain().await;
    let mut alice = TestNode::behind_nat(&seed).await;
    let mut bob = TestNode::behind_nat(&seed).await;
    alice.track_id_only(&bob).await;
    bob.track_id_only(&alice).await;
    let via = seed.id();
    assert_eq!(alice.connected_to(bob.id()).await, Path::Relayed { via });
    assert_eq!(bob.connected_to(alice.id()).await, Path::Relayed { via });
    assert_chat(&mut alice, &mut bob).await;
    assert!(seed.node.stats().await.unwrap().relayed_circuits >= 1);

    // The connection depends on the relay and comes back with it.
    let seed = seed.restart(|_| {}).await;
    drop(seed.events);
    let gone = |peer| {
        move |event| {
            matches!(event, NodeEvent::PeerDisconnected { peer: p } if p == peer).then_some(())
        }
    };
    alice.wait(gone(bob.id())).await;
    bob.wait(gone(alice.id())).await;
}

#[tokio::test]
async fn a_relay_can_refuse() {
    let seed = TestNode::start(|config| config.relay = false).await;
    let alice = TestNode::behind_nat(&seed).await;
    let bob = TestNode::behind_nat(&seed).await;
    alice.track_id_only(&bob).await;
    sleep(Duration::from_secs(3)).await;
    assert!(matches!(alice.say(bob.id(), "hi").await, Err(NodeError::NotConnected)));
}

#[tokio::test]
async fn calling_each_other_at_once_settles_on_one_connection() {
    let mut alice = TestNode::plain().await;
    let mut bob = TestNode::plain().await;
    tokio::join!(alice.track(&bob), bob.track(&alice));
    alice.connected_to(bob.id()).await;
    bob.connected_to(alice.id()).await;

    // Talk past the point where the spare connection is closed.
    for _ in 0..12 {
        assert_chat(&mut alice, &mut bob).await;
        sleep(Duration::from_millis(500)).await;
    }
    for node in [&mut alice, &mut bob] {
        while let Ok(event) = node.events.try_recv() {
            assert!(!matches!(event, NodeEvent::PeerDisconnected { .. }), "{event:?}");
        }
    }
}

#[tokio::test]
async fn reconnects_after_a_restart_on_a_new_port() {
    let seed = TestNode::plain().await;
    let mut alice = TestNode::with_seed(&seed).await;
    let mut bob = TestNode::with_seed(&seed).await;
    let (bob_id, old_addr) = (bob.id(), bob.node.listen_addr());
    alice.track_id_only(&bob).await;
    alice.connected_to(bob_id).await;

    bob = bob.restart(|_| {}).await;
    assert_eq!(bob.id(), bob_id);
    assert_ne!(bob.node.listen_addr(), old_addr);
    alice.connected_to(bob_id).await;
    assert_chat(&mut alice, &mut bob).await;
}

#[tokio::test]
async fn silent_peers_are_noticed() {
    let mut alice = TestNode::plain().await;
    // Completes the handshake and then never says anything again.
    let identity = std::sync::Arc::new(Identity::generate());
    let addr = alice.node.listen_addr();
    let wire = ceky_transport::connect(addr, PATIENCE).await.unwrap();
    let hello =
        ceky_protocol::message::Hello { instance: 1, sequence: 1, listen_port: 1, relay: false };
    let role = crate::link::Role::Initiator;
    let _link = crate::link::Link::handshake(wire, &identity, role, &hello).await.unwrap();
    let peer = identity.peer_id();
    alice.connected_to(peer).await;
    alice.wait(|event| (event == NodeEvent::PeerDisconnected { peer }).then_some(())).await;
}

#[tokio::test]
async fn impostors_are_not_accepted() {
    let mut alice = TestNode::plain().await;
    let bob = TestNode::plain().await;
    let mallory = TestNode::plain().await;
    // Bob's id, but Mallory's address.
    let fake = PeerAddress { peer_id: bob.id(), addrs: vec![mallory.node.listen_addr()] };
    alice.node.track(fake).await.unwrap();
    sleep(Duration::from_secs(2)).await;
    assert!(alice.events.try_recv().is_err(), "nobody should have been connected");
    assert!(matches!(alice.say(bob.id(), "hi").await, Err(NodeError::NotConnected)));
}

#[tokio::test]
async fn unacknowledged_messages_are_reported() {
    let mut alice = TestNode::plain().await;
    let bob = TestNode::plain().await;
    alice.track(&bob).await;
    alice.connected_to(bob.id()).await;
    // Bob's application never reads its events.
    let result = alice.say(bob.id(), "anybody there?").await;
    assert!(matches!(result, Err(NodeError::NotAcknowledged)), "{result:?}");
    let result = alice.node.send(bob.id(), vec![0; MAX_MESSAGE_SIZE + 1].into()).await;
    assert!(matches!(result, Err(NodeError::MessageTooLarge)));
}

#[tokio::test]
async fn garbage_does_not_hurt_the_node() {
    let mut alice = TestNode::plain().await;
    let addr = alice.node.listen_addr();
    for garbage in [&b"GET / HTTP/1.1\r\n\r\n"[..], &[0xCE, 0x4B, 2, 1], &[0xFF; 5000], &[]] {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = stream.write_all(garbage).await;
    }
    let mut bob = TestNode::plain().await;
    bob.track(&alice).await;
    bob.connected_to(alice.id()).await;
    assert_chat(&mut alice, &mut bob).await;
}

#[tokio::test]
async fn a_node_does_not_connect_to_itself() {
    let alice = TestNode::plain().await;
    assert!(matches!(alice.node.track(alice.id().into()).await, Err(NodeError::IsSelf)));
    alice.node.add_seed(alice.node.listen_addr()).await.unwrap();
    sleep(Duration::from_millis(500)).await;
    assert!(alice.node.stats().await.unwrap().peers.is_empty());
}

async fn offered(node: &mut TestNode) -> (PeerId, TransferId, String) {
    node.wait(|event| match event {
        NodeEvent::Transfer(TransferEvent::Offered { peer, id, name, .. }) => {
            Some((peer, id, name))
        }
        _ => None,
    })
    .await
}

async fn finished(node: &mut TestNode) -> std::path::PathBuf {
    node.wait(|event| match event {
        NodeEvent::Transfer(TransferEvent::Completed { path, .. }) => Some(path),
        NodeEvent::Transfer(TransferEvent::Failed { reason, .. }) => panic!("failed: {reason}"),
        _ => None,
    })
    .await
}

#[tokio::test]
async fn files_travel_both_ways_at_once() {
    let mut alice = TestNode::plain().await;
    let mut bob = TestNode::plain().await;
    alice.track(&bob).await;
    alice.connected_to(bob.id()).await;
    bob.connected_to(alice.id()).await;

    let data: Vec<u8> = (0..8_000_000u32).map(|i| (i >> 3) as u8).collect();
    for (from, to) in [(&alice, &bob), (&bob, &alice)] {
        let path = from.dir.path().join("foto.raw");
        std::fs::write(&path, &data).unwrap();
        from.node.send_file(to.id(), path).await.unwrap();
    }
    for node in [&mut alice, &mut bob] {
        let (peer, id, name) = offered(node).await;
        assert_eq!(name, "foto.raw");
        node.node.accept_file(peer, id).await.unwrap();
    }
    for node in [&mut alice, &mut bob] {
        // One completion for the sent file, one for the received file.
        let paths = [finished(node).await, finished(node).await];
        let saved = node.config.download_dir.join("foto.raw");
        assert!(paths.contains(&saved));
        assert!(std::fs::read(saved).unwrap() == data);
    }
}

#[tokio::test]
async fn a_transfer_survives_switching_to_a_better_path() {
    let seed = TestNode::plain().await;
    let mut alice = TestNode::behind_nat(&seed).await;
    let mut bob = TestNode::behind_nat(&seed).await;
    alice.track_id_only(&bob).await;
    assert!(!alice.connected_to(bob.id()).await.is_direct());

    let data: Vec<u8> = (0..30_000_000u32).map(|i| (i >> 5) as u8).collect();
    let path = alice.dir.path().join("video.mkv");
    std::fs::write(&path, &data).unwrap();
    alice.node.send_file(bob.id(), path).await.unwrap();
    let (peer, id, _) = offered(&mut bob).await;
    bob.node.accept_file(peer, id).await.unwrap();
    bob.wait(|event| {
        matches!(event, NodeEvent::Transfer(TransferEvent::Progress { .. })).then_some(())
    })
    .await;

    // Bob turns out to be reachable after all.
    let connector = alice.node.connector();
    let expect = Expect { peer: Some(bob.id()), transient: false };
    connector.dial(bob.node.listen_addr(), expect).await.unwrap();
    let saved = finished(&mut bob).await;
    assert!(std::fs::read(saved).unwrap() == data);
    let peers = alice.node.stats().await.unwrap().peers;
    assert!(peers.iter().any(|info| info.peer == bob.id() && info.path.is_direct()));
}

#[tokio::test]
async fn unreachable_peers_are_offered_as_relayable_without_an_address() {
    let seed = TestNode::plain().await;
    let mut alice = TestNode::behind_nat(&seed).await;
    alice.connected_to(seed.id()).await;
    let mut bob = TestNode::with_seed(&seed).await;
    bob.connected_to(seed.id()).await;
    let query =
        |reply| crate::client::Command::FindNode { peer: seed.id(), target: alice.id(), reply };
    let nodes = bob.node.connector().client.call(query).await.unwrap();
    let entry = nodes.iter().find(|node| node.id == *alice.id().as_bytes()).unwrap();
    assert_eq!(entry.addr, None);
    assert!(entry.relayable);
}

#[tokio::test]
async fn starting_twice_on_one_port_fails_cleanly() {
    let alice = TestNode::plain().await;
    let addr: SocketAddr = alice.node.listen_addr();
    let mut config = alice.config.clone();
    config.listen = addr;
    config.key_file = alice.dir.path().join("other.key");
    assert!(matches!(start(config).await, Err(NodeError::Transport(_))));
}
