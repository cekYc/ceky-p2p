//! A single authenticated, encrypted connection to a peer.
//!
//! The same code runs over a TCP stream and over a relayed circuit, which is
//! what makes relayed connections end-to-end encrypted.

use bytes::Bytes;
use ceky_crypto::{CryptoError, Established, Identity, Initiator, PeerId, Responder};
use ceky_protocol::message::Hello;
use ceky_protocol::{DecodeError, Frame, MAX_PAYLOAD_SIZE, MessageType, ProtocolError};
use ceky_transport::FrameStream;
use futures::{Sink, SinkExt, Stream, StreamExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, sleep, timeout};
use tokio_util::sync::CancellationToken;

/// Time a closing link gets to deliver its goodbye.
const CLOSE_GRACE: Duration = Duration::from_millis(500);

/// Identifies a link within this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct LinkId(pub u64);

/// A decrypted message on its way from or to a link.
#[derive(Debug, Clone)]
pub(crate) struct Message {
    pub msg_type: MessageType,
    pub payload: Bytes,
}

/// Sent by the task of a link.
#[derive(Debug)]
pub(crate) enum LinkEvent {
    Received(LinkId, Message),
    Closed(LinkId, LinkError),
}

#[derive(Debug, Error)]
pub(crate) enum LinkError {
    #[error("closed")]
    Closed,
    #[error("timed out")]
    TimedOut,
    #[error("unexpected {0} message")]
    Unexpected(MessageType),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Decode(#[from] DecodeError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

/// Something that carries frames in both directions.
pub(crate) trait Wire:
    Stream<Item = Result<Frame, ProtocolError>>
    + Sink<Frame, Error = ProtocolError>
    + Unpin
    + Send
    + 'static
{
    /// The peer has proven its identity.
    fn authenticated(&mut self) {}
}

impl Wire for FrameStream {
    fn authenticated(&mut self) {
        self.codec_mut().set_max_payload(MAX_PAYLOAD_SIZE);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Initiator,
    Responder,
}

/// Traffic counters shared by all links.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub sent: AtomicU64,
    pub received: AtomicU64,
}

/// The type is authenticated along with the payload, so nobody on the path
/// can turn one kind of message into another.
fn associated_data(msg_type: MessageType) -> [u8; 1] {
    [msg_type.as_byte()]
}

/// A link that finished its handshake.
pub(crate) struct Link<W> {
    wire: W,
    session: Established,
    /// What the peer told about itself.
    pub hello: Hello,
}

impl<W: Wire> Link<W> {
    pub fn peer_id(&self) -> PeerId {
        self.session.peer_id
    }

    /// Authenticate the other side and exchange [`Hello`]s.
    pub async fn handshake(
        mut wire: W,
        identity: &Arc<Identity>,
        role: Role,
        hello: &Hello,
    ) -> Result<Self, LinkError> {
        let mut session = match role {
            Role::Initiator => {
                let (state, message1) = Initiator::start(identity.clone());
                wire.send(Frame::plain(MessageType::Handshake, message1)).await?;
                let message2 = expect(&mut wire, MessageType::Handshake).await?;
                let (message3, session) = state.finish(&message2.payload)?;
                wire.send(Frame::plain(MessageType::Handshake, message3)).await?;
                session
            }
            Role::Responder => {
                let message1 = expect(&mut wire, MessageType::Handshake).await?;
                let (state, message2) = Responder::respond(identity, &message1.payload)?;
                wire.send(Frame::plain(MessageType::Handshake, message2)).await?;
                let message3 = expect(&mut wire, MessageType::Handshake).await?;
                state.finish(&message3.payload)?
            }
        };

        let ad = associated_data(MessageType::Hello);
        let (nonce, sealed) = session.sealer.seal(&ad, &hello.encode())?;
        wire.send(Frame::encrypted(MessageType::Hello, nonce, sealed)).await?;
        let frame = expect(&mut wire, MessageType::Hello).await?;
        let hello = session.opener.open(frame.request_id, &ad, &frame.payload)?;
        let hello = Hello::decode(hello.into())?;

        wire.authenticated();
        Ok(Self { wire, session, hello })
    }

    /// Carry messages until the connection ends, and return why it did.
    pub async fn run(
        self,
        id: LinkId,
        mut outgoing: mpsc::Receiver<Message>,
        events: mpsc::Sender<LinkEvent>,
        cancel: CancellationToken,
        keepalive: Duration,
        counters: Arc<Counters>,
    ) -> LinkError {
        let (mut sink, mut stream) = self.wire.split();
        let Established { mut sealer, mut opener, .. } = self.session;

        let write = async {
            let mut ping = tokio::time::interval(keepalive);
            ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                let (msg_type, payload) = tokio::select! {
                    biased;
                    () = cancel.cancelled() => (MessageType::Disconnect, Bytes::new()),
                    message = outgoing.recv() => match message {
                        Some(message) => (message.msg_type, message.payload),
                        None => (MessageType::Disconnect, Bytes::new()),
                    },
                    _ = ping.tick() => (MessageType::Ping, Bytes::new()),
                };
                let (nonce, sealed) = sealer.seal(&associated_data(msg_type), &payload)?;
                let frame = Frame::encrypted(msg_type, nonce, sealed);
                counters.sent.fetch_add(frame.wire_size() as u64, Relaxed);
                sink.feed(frame).await?;
                if msg_type == MessageType::Disconnect {
                    sink.close().await?;
                    return Err(LinkError::Closed);
                }
                if outgoing.is_empty() {
                    sink.flush().await?;
                }
            }
        };

        let read = async {
            loop {
                let frame = match timeout(keepalive * 3, stream.next()).await {
                    Ok(Some(frame)) => frame?,
                    Ok(None) => return Err(LinkError::Closed),
                    Err(_) => return Err(LinkError::TimedOut),
                };
                let msg_type = frame.msg_type;
                if !frame.flags.is_encrypted() {
                    return Err(LinkError::Unexpected(msg_type));
                }
                counters.received.fetch_add(frame.wire_size() as u64, Relaxed);
                let payload =
                    opener.open(frame.request_id, &associated_data(msg_type), &frame.payload)?;
                match msg_type {
                    MessageType::Ping => {}
                    MessageType::Disconnect => return Err(LinkError::Closed),
                    MessageType::Handshake | MessageType::Hello => {
                        return Err(LinkError::Unexpected(msg_type));
                    }
                    _ => {
                        let message = Message { msg_type, payload: payload.into() };
                        if events.send(LinkEvent::Received(id, message)).await.is_err() {
                            return Err(LinkError::Closed);
                        }
                    }
                }
            }
        };

        // Reading and writing progress independently. Otherwise two peers
        // sending large files to each other could each wait for the other to
        // read first.
        let result: Result<(), LinkError> = tokio::select! {
            result = write => result,
            result = read => result,
            () = async { cancel.cancelled().await; sleep(CLOSE_GRACE).await } => Ok(()),
        };
        result.err().unwrap_or(LinkError::Closed)
    }
}

async fn expect<W: Wire>(wire: &mut W, msg_type: MessageType) -> Result<Frame, LinkError> {
    let frame = wire.next().await.ok_or(LinkError::Closed)??;
    if frame.msg_type != msg_type {
        return Err(LinkError::Unexpected(frame.msg_type));
    }
    Ok(frame)
}
