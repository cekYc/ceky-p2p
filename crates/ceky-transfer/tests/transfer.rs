//! Two managers wired directly to each other.

use ceky_crypto::PeerId;
use ceky_protocol::MessageType;
use ceky_protocol::transfer::{FileOffer, TransferId};
use ceky_transfer::{CHUNK_SIZE, Direction, FailReason, Output, TransferEvent, TransferManager};
use std::path::PathBuf;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::mpsc::UnboundedReceiver;

const ALICE: PeerId = PeerId::from_bytes([1; 32]);
const BOB: PeerId = PeerId::from_bytes([2; 32]);

struct Net {
    dir: TempDir,
    alice: TransferManager,
    bob: TransferManager,
    alice_out: UnboundedReceiver<Output>,
    bob_out: UnboundedReceiver<Output>,
    /// Chunks that reached Bob.
    chunks: usize,
}

impl Net {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (alice, alice_out) = TransferManager::new(dir.path().join("alice"));
        let (bob, bob_out) = TransferManager::new(dir.path().join("bob"));
        Self { dir, alice, bob, alice_out, bob_out, chunks: 0 }
    }

    fn file(&self, name: &str, size: usize) -> (PathBuf, Vec<u8>) {
        let data: Vec<u8> = (0..size).map(|i| (i * 31 / 7) as u8).collect();
        let path = self.dir.path().join(name);
        std::fs::write(&path, &data).unwrap();
        (path, data)
    }

    fn downloads(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.dir.path().join("bob")) else { return vec![] };
        let mut names: Vec<_> =
            entries.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// Deliver messages until one side emits an event other than progress.
    async fn next_event(&mut self) -> (PeerId, TransferEvent) {
        loop {
            let (owner, output) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::select! {
                    Some(output) = self.alice_out.recv() => (ALICE, output),
                    Some(output) = self.bob_out.recv() => (BOB, output),
                }
            })
            .await
            .expect("transfer is stuck");
            match output {
                Output::Send { peer, msg_type, payload } => {
                    self.chunks += (msg_type == MessageType::FileChunk) as usize;
                    let to = if peer == ALICE { &mut self.alice } else { &mut self.bob };
                    to.handle(owner, msg_type, payload).unwrap();
                }
                Output::Event(TransferEvent::Progress { done, total, .. }) => {
                    assert!(done <= total);
                }
                Output::Event(event) => return (owner, event),
            }
        }
    }

    async fn offered(&mut self) -> TransferId {
        match self.next_event().await {
            (BOB, TransferEvent::Offered { peer: ALICE, id, .. }) => id,
            other => panic!("expected an offer, got {other:?}"),
        }
    }

    async fn completed(&mut self) -> PathBuf {
        let mut saved = None;
        for _ in 0..2 {
            match self.next_event().await {
                (BOB, TransferEvent::Completed { direction: Direction::Incoming, path, .. }) => {
                    saved = Some(path);
                }
                (ALICE, TransferEvent::Completed { direction: Direction::Outgoing, .. }) => {}
                other => panic!("expected completion, got {other:?}"),
            }
        }
        saved.unwrap()
    }
}

#[tokio::test]
async fn files_of_every_shape_arrive_intact() {
    let chunk = CHUNK_SIZE as usize;
    for size in [0, 1, chunk - 1, chunk, chunk + 1, 40 * chunk + 123] {
        let mut net = Net::new();
        let (path, data) = net.file("rapor.pdf", size);
        net.alice.send_file(BOB, path);
        let id = net.offered().await;
        assert!(net.downloads().is_empty(), "nothing is written before accepting");
        assert!(net.bob.accept(ALICE, id));
        let saved = net.completed().await;
        assert_eq!(std::fs::read(saved).unwrap(), data, "size {size}");
        assert_eq!(net.downloads(), ["rapor.pdf"]);
    }
}

#[tokio::test]
async fn interrupted_transfer_resumes_where_it_stopped() {
    let mut net = Net::new();
    let (path, data) = net.file("video.mkv", 60 * CHUNK_SIZE as usize);
    net.alice.send_file(BOB, path.clone());
    let id = net.offered().await;
    net.bob.accept(ALICE, id);

    // Deliver a part of the file, then lose the connection.
    while net.chunks < 25 {
        let step = tokio::time::timeout(Duration::from_millis(1), net.next_event()).await;
        assert!(step.is_err(), "unexpected event {step:?}");
    }
    net.alice.peer_disconnected(BOB);
    net.bob.peer_disconnected(ALICE);
    for _ in 0..2 {
        let (_, event) = net.next_event().await;
        assert!(
            matches!(event, TransferEvent::Failed { reason: FailReason::Disconnected, .. }),
            "{event:?}"
        );
    }

    net.chunks = 0;
    net.alice.send_file(BOB, path);
    let id = net.offered().await;
    net.bob.accept(ALICE, id);
    let saved = net.completed().await;
    assert_eq!(std::fs::read(saved).unwrap(), data);
    assert!(net.chunks < 60, "everything was sent again");
    assert_eq!(net.downloads(), ["video.mkv"]);
}

#[tokio::test]
async fn declining_and_cancelling_reach_the_other_side() {
    let mut net = Net::new();
    let (path, _) = net.file("a.bin", 10);

    net.alice.send_file(BOB, path.clone());
    let id = net.offered().await;
    assert!(net.bob.cancel(ALICE, id));
    let (owner, event) = net.next_event().await;
    assert_eq!(owner, ALICE);
    assert!(matches!(event, TransferEvent::Failed { reason: FailReason::Declined, .. }));

    let sent = net.alice.send_file(BOB, path);
    let id = net.offered().await;
    assert_eq!(sent, id);
    assert!(net.alice.cancel(BOB, id));
    for _ in 0..2 {
        match net.next_event().await {
            (ALICE, TransferEvent::Failed { reason, .. }) => {
                assert_eq!(reason, FailReason::Cancelled)
            }
            (_, TransferEvent::Failed { reason, .. }) => {
                assert_eq!(reason, FailReason::CancelledByPeer);
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(!net.bob.accept(ALICE, id), "the offer is gone");
    assert!(net.downloads().is_empty());
}

#[tokio::test]
async fn a_malicious_sender_cannot_escape_or_corrupt() {
    let mut net = Net::new();
    let offer = FileOffer {
        id: TransferId([9; 16]),
        name: "../../../evil.sh".into(),
        size: 5,
        chunk_size: CHUNK_SIZE,
        hash: [0; 32], // does not match the content
    };
    net.bob.handle(ALICE, MessageType::FileOffer, offer.encode()).unwrap();
    let (_, event) = net.next_event().await;
    assert!(matches!(&event, TransferEvent::Offered { name, .. } if name == "evil.sh"));

    // Someone else cannot answer for, or feed data into, Alice's transfer.
    let mallory = PeerId::from_bytes([7; 32]);
    assert!(!net.bob.accept(mallory, offer.id));
    assert!(net.bob.accept(ALICE, offer.id));
    let chunk = ceky_protocol::transfer::FileChunk {
        id: offer.id,
        index: 0,
        data: bytes::Bytes::from_static(b"virus"),
    };
    net.bob.handle(mallory, MessageType::FileChunk, chunk.encode()).unwrap();
    net.bob.handle(ALICE, MessageType::FileChunk, chunk.encode()).unwrap();
    let (_, event) = net.next_event().await;
    assert!(
        matches!(event, TransferEvent::Failed { reason: FailReason::Corrupted, .. }),
        "{event:?}"
    );
    assert!(net.downloads().is_empty());
    assert!(!net.dir.path().join("evil.sh").exists());
}

#[tokio::test]
async fn missing_files_are_reported() {
    let mut net = Net::new();
    net.alice.send_file(BOB, net.dir.path().join("does-not-exist"));
    let (owner, event) = net.next_event().await;
    assert_eq!(owner, ALICE);
    assert!(matches!(event, TransferEvent::Failed { reason: FailReason::Io(_), .. }));
}
