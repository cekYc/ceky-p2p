//! [`TransferManager`]: keeps track of transfers and routes messages to them.

use crate::{file_name, receive, send};
use bytes::Bytes;
use ceky_crypto::PeerId;
use ceky_protocol::transfer::{FileChunk, FileOffer, FileProgress, FileRef, TransferId};
use ceky_protocol::{DecodeError, MessageType};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::debug;

/// Offers from one peer that may wait for a decision at the same time.
const MAX_OPEN_OFFERS: usize = 32;

/// Messages a transfer may have queued. Twice the window, so only a peer that
/// ignores the window can fill it.
const QUEUE: usize = 2 * crate::WINDOW as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    Outgoing,
    Incoming,
}

/// Why a transfer ended without the file arriving.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FailReason {
    #[error("declined")]
    Declined,
    #[error("cancelled")]
    Cancelled,
    #[error("cancelled by the other side")]
    CancelledByPeer,
    #[error("connection lost")]
    Disconnected,
    #[error("the other side stopped responding")]
    Stalled,
    #[error("the received file is damaged")]
    Corrupted,
    #[error("the same file is already being received")]
    Duplicate,
    #[error("the other side broke the protocol")]
    Protocol,
    #[error("{0}")]
    Io(String),
}

impl From<std::io::Error> for FailReason {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Something the user of the node should know about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    /// A peer wants to send a file and waits for a decision.
    Offered {
        peer: PeerId,
        id: TransferId,
        name: String,
        size: u64,
    },
    Progress {
        peer: PeerId,
        id: TransferId,
        direction: Direction,
        done: u64,
        total: u64,
    },
    /// The file arrived in full. `path` is the source or the saved file.
    Completed {
        peer: PeerId,
        id: TransferId,
        direction: Direction,
        path: PathBuf,
    },
    Failed {
        peer: PeerId,
        id: TransferId,
        direction: Direction,
        reason: FailReason,
    },
}

/// What the node has to do on behalf of a transfer.
#[derive(Debug)]
pub enum Output {
    Send { peer: PeerId, msg_type: MessageType, payload: Bytes },
    Event(TransferEvent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub peer: PeerId,
    pub id: TransferId,
    pub direction: Direction,
}

/// Input of a running transfer.
#[derive(Debug)]
pub(crate) enum Signal {
    Accepted {
        next_chunk: u32,
    },
    Acked {
        next_chunk: u32,
    },
    Chunk(FileChunk),
    Completed,
    /// End now for the given reason.
    Stop(FailReason),
}

/// Handle through which a running transfer talks to the outside.
#[derive(Clone)]
pub(crate) struct Link {
    pub key: Key,
    output: mpsc::UnboundedSender<Output>,
}

impl Link {
    pub fn send(&self, msg_type: MessageType, payload: Bytes) {
        let _ = self.output.send(Output::Send { peer: self.key.peer, msg_type, payload });
    }

    fn event(&self, event: TransferEvent) {
        let _ = self.output.send(Output::Event(event));
    }

    /// Report how a transfer ended, and tell the peer if it does not know yet.
    pub fn finish(&self, result: Result<PathBuf, FailReason>) {
        let Key { peer, id, direction } = self.key;
        match result {
            Ok(path) => self.event(TransferEvent::Completed { peer, id, direction, path }),
            Err(reason) => {
                debug!(%id, %reason, "transfer failed");
                let peer_knows = matches!(
                    reason,
                    FailReason::Declined | FailReason::CancelledByPeer | FailReason::Disconnected
                );
                if !peer_knows {
                    self.send(MessageType::FileCancel, FileRef { id }.encode());
                }
                self.event(TransferEvent::Failed { peer, id, direction, reason });
            }
        }
    }
}

/// Emits progress events, but not more often than anyone can read them.
pub(crate) struct Progress {
    link: Link,
    total: u64,
    last: Option<Instant>,
}

impl Progress {
    pub fn new(link: Link, total: u64) -> Self {
        Self { link, total, last: None }
    }

    pub fn update(&mut self, done: u64) {
        let due = self.last.is_none_or(|last| last.elapsed() >= Duration::from_millis(100));
        if due || done == self.total {
            self.last = Some(Instant::now());
            let Key { peer, id, direction } = self.link.key;
            let total = self.total;
            self.link.event(TransferEvent::Progress { peer, id, direction, done, total });
        }
    }
}

enum Entry {
    /// Incoming offer the user has not decided on.
    Offered(FileOffer),
    Running {
        signals: mpsc::Sender<Signal>,
        /// Hash of the file being received.
        receiving: Option<[u8; 32]>,
    },
}

/// All transfers of a node.
///
/// Methods return immediately, the work happens in one task per transfer.
/// They must be called within a tokio runtime.
pub struct TransferManager {
    download_dir: PathBuf,
    output: mpsc::UnboundedSender<Output>,
    entries: HashMap<Key, Entry>,
}

impl TransferManager {
    /// Received files are placed in `download_dir`, which is created on demand.
    pub fn new(download_dir: PathBuf) -> (Self, mpsc::UnboundedReceiver<Output>) {
        let (output, outputs) = mpsc::unbounded_channel();
        (Self { download_dir, output, entries: HashMap::new() }, outputs)
    }

    fn link(&self, key: Key) -> Link {
        Link { key, output: self.output.clone() }
    }

    fn start(&mut self, key: Key, receiving: Option<[u8; 32]>) -> mpsc::Receiver<Signal> {
        // Finished transfers have dropped their receiver.
        self.entries.retain(
            |_, entry| !matches!(entry, Entry::Running { signals, .. } if signals.is_closed()),
        );
        let (signals, inbox) = mpsc::channel(QUEUE);
        self.entries.insert(key, Entry::Running { signals, receiving });
        inbox
    }

    /// Offer a file to a peer.
    pub fn send_file(&mut self, peer: PeerId, path: PathBuf) -> TransferId {
        let id = TransferId(rand::random());
        let key = Key { peer, id, direction: Direction::Outgoing };
        let inbox = self.start(key, None);
        let link = self.link(key);
        tokio::spawn(async move {
            let result = send::run(&link, &path, inbox).await;
            link.finish(result.map(|()| path));
        });
        id
    }

    /// Accept an offer. Returns `false` if there is no such offer.
    pub fn accept(&mut self, peer: PeerId, id: TransferId) -> bool {
        let key = Key { peer, id, direction: Direction::Incoming };
        let offer = match self.entries.remove(&key) {
            Some(Entry::Offered(offer)) => offer,
            Some(running) => {
                self.entries.insert(key, running);
                return false;
            }
            None => return false,
        };
        let link = self.link(key);
        let duplicate = self.entries.values().any(|entry| {
            matches!(entry, Entry::Running { signals, receiving }
                if *receiving == Some(offer.hash) && !signals.is_closed())
        });
        if duplicate {
            link.finish(Err(FailReason::Duplicate));
            return true;
        }
        let inbox = self.start(key, Some(offer.hash));
        let dir = self.download_dir.clone();
        tokio::spawn(async move {
            let result = receive::run(&link, &dir, &offer, inbox).await;
            link.finish(result);
        });
        true
    }

    /// Decline an offer, or stop a transfer that is already running.
    /// Returns `false` if there is nothing to stop.
    pub fn cancel(&mut self, peer: PeerId, id: TransferId) -> bool {
        let mut found = false;
        for direction in [Direction::Incoming, Direction::Outgoing] {
            let key = Key { peer, id, direction };
            match self.entries.remove(&key) {
                Some(Entry::Offered(_)) => {
                    self.link(key).send(MessageType::FileReject, FileRef { id }.encode());
                    found = true;
                }
                Some(Entry::Running { signals, .. }) => {
                    found |= stop(signals, FailReason::Cancelled);
                }
                None => {}
            }
        }
        found
    }

    /// End everything involving a peer that is no longer connected.
    pub fn peer_disconnected(&mut self, peer: PeerId) {
        let gone: Vec<_> = self.entries.extract_if(|key, _| key.peer == peer).collect();
        for (key, entry) in gone {
            match entry {
                Entry::Offered(_) => self.link(key).finish(Err(FailReason::Disconnected)),
                Entry::Running { signals, .. } => {
                    stop(signals, FailReason::Disconnected);
                }
            }
        }
    }

    /// Process a file message from a connected peer.
    pub fn handle(
        &mut self,
        peer: PeerId,
        msg_type: MessageType,
        payload: Bytes,
    ) -> Result<(), DecodeError> {
        use Direction::{Incoming, Outgoing};
        match msg_type {
            MessageType::FileOffer => self.handle_offer(peer, FileOffer::decode(payload)?),
            MessageType::FileAccept => {
                let FileProgress { id, next_chunk } = FileProgress::decode(payload)?;
                self.signal(Key { peer, id, direction: Outgoing }, Signal::Accepted { next_chunk });
            }
            MessageType::FileChunkAck => {
                let FileProgress { id, next_chunk } = FileProgress::decode(payload)?;
                self.signal(Key { peer, id, direction: Outgoing }, Signal::Acked { next_chunk });
            }
            MessageType::FileChunk => {
                let chunk = FileChunk::decode(payload)?;
                let key = Key { peer, id: chunk.id, direction: Incoming };
                self.signal(key, Signal::Chunk(chunk));
            }
            MessageType::FileComplete => {
                let id = FileRef::decode(payload)?.id;
                self.signal(Key { peer, id, direction: Outgoing }, Signal::Completed);
            }
            MessageType::FileReject => {
                let id = FileRef::decode(payload)?.id;
                let key = Key { peer, id, direction: Outgoing };
                self.signal(key, Signal::Stop(FailReason::Declined));
            }
            MessageType::FileCancel => {
                let id = FileRef::decode(payload)?.id;
                for direction in [Incoming, Outgoing] {
                    self.handle_cancel(Key { peer, id, direction });
                }
            }
            other => debug!(%other, "not a file message"),
        }
        Ok(())
    }

    fn handle_offer(&mut self, peer: PeerId, offer: FileOffer) {
        let id = offer.id;
        let key = Key { peer, id, direction: Direction::Incoming };
        let open = self
            .entries
            .iter()
            .filter(|(key, entry)| key.peer == peer && matches!(entry, Entry::Offered(_)))
            .count();
        if open >= MAX_OPEN_OFFERS || self.entries.contains_key(&key) {
            self.link(key).send(MessageType::FileReject, FileRef { id }.encode());
            return;
        }
        let name = file_name::sanitize(&offer.name);
        self.link(key).event(TransferEvent::Offered { peer, id, name, size: offer.size });
        self.entries.insert(key, Entry::Offered(offer));
    }

    fn handle_cancel(&mut self, key: Key) {
        match self.entries.remove(&key) {
            Some(Entry::Offered(_)) => self.link(key).finish(Err(FailReason::CancelledByPeer)),
            Some(Entry::Running { signals, .. }) => {
                stop(signals, FailReason::CancelledByPeer);
            }
            None => {}
        }
    }

    fn signal(&mut self, key: Key, signal: Signal) {
        if let Some(Entry::Running { signals, .. }) = self.entries.get(&key)
            && let Err(mpsc::error::TrySendError::Full(_)) = signals.try_send(signal)
        {
            // The peer ignores the window. Dropping the sender ends the task.
            self.entries.remove(&key);
        }
    }
}

/// Ask a transfer to stop, even if its queue is full right now.
/// Returns `false` if it had already ended.
fn stop(signals: mpsc::Sender<Signal>, reason: FailReason) -> bool {
    if signals.is_closed() {
        return false;
    }
    tokio::spawn(async move { signals.send(Signal::Stop(reason)).await });
    true
}
