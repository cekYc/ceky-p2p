//! [`CircuitWire`]: a wire that runs through another peer.

use crate::link::{Message, Wire};
use ceky_crypto::PeerId;
use ceky_protocol::message::{Relay, RelayBody, RelayLeg};
use ceky_protocol::{Frame, FrameCodec, MessageType, ProtocolError};
use futures::{Sink, Stream};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

/// Frames a circuit may hold before the link behind it picks them up.
const QUEUE: usize = 256;

/// Our end of a relayed circuit.
///
/// Every frame is wrapped into a [`Relay`] message on the link to the relay.
/// Dropping the wire closes the circuit.
pub(crate) struct CircuitWire {
    remote: PeerId,
    circuit: u64,
    incoming: mpsc::Receiver<Frame>,
    relay: PollSender<Message>,
    /// Kept separately so that `drop` can still send.
    relay_tx: mpsc::Sender<Message>,
}

impl CircuitWire {
    /// Create a circuit to `remote` over the link behind `relay`.
    /// The sender feeds it the frames arriving from the relay.
    pub fn new(
        remote: PeerId,
        circuit: u64,
        relay: mpsc::Sender<Message>,
    ) -> (Self, mpsc::Sender<Frame>) {
        let (feed, incoming) = mpsc::channel(QUEUE);
        let wire = Self {
            remote,
            circuit,
            incoming,
            relay: PollSender::new(relay.clone()),
            relay_tx: relay,
        };
        (wire, feed)
    }

    fn wrap(&self, body: RelayBody) -> Message {
        relay_message(RelayLeg::ToRelay, self.remote, self.circuit, body)
    }
}

pub(crate) fn relay_message(leg: RelayLeg, peer: PeerId, circuit: u64, body: RelayBody) -> Message {
    let payload = Relay { leg, peer: *peer.as_bytes(), circuit, body }.encode();
    Message { msg_type: MessageType::Relay, payload }
}

impl Wire for CircuitWire {}

impl Drop for CircuitWire {
    fn drop(&mut self) {
        let _ = self.relay_tx.try_send(self.wrap(RelayBody::Close));
    }
}

impl Stream for CircuitWire {
    type Item = Result<Frame, ProtocolError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.incoming.poll_recv(cx).map(|frame| frame.map(Ok))
    }
}

fn relay_gone<E>(_: E) -> ProtocolError {
    io::Error::from(io::ErrorKind::BrokenPipe).into()
}

impl Sink<Frame> for CircuitWire {
    type Error = ProtocolError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), ProtocolError>> {
        ready!(self.relay.poll_reserve(cx)).map_err(relay_gone)?;
        Poll::Ready(Ok(()))
    }

    fn start_send(mut self: Pin<&mut Self>, frame: Frame) -> Result<(), ProtocolError> {
        let bytes = FrameCodec::encode_to_bytes(frame)?.freeze();
        let message = self.wrap(RelayBody::Frame(bytes));
        self.relay.send_item(message).map_err(relay_gone)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), ProtocolError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), ProtocolError>> {
        Poll::Ready(Ok(()))
    }
}
