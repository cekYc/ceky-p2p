//! Framed TCP streams.

use crate::TransportError;
use ceky_protocol::{FrameCodec, MAX_HANDSHAKE_PAYLOAD_SIZE};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::Framed;

#[cfg(not(feature = "chaos"))]
type Socket = TcpStream;
#[cfg(feature = "chaos")]
type Socket = crate::chaos::ChaosStream<TcpStream>;

/// A TCP connection that sends and receives frames.
///
/// Starts out accepting only small payloads. Raise the limit through
/// `codec_mut().set_max_payload()` once the peer has authenticated.
pub type FrameStream = Framed<Socket, FrameCodec>;

fn framed(stream: TcpStream) -> FrameStream {
    // Chat messages are small and should leave immediately.
    let _ = stream.set_nodelay(true);
    #[cfg(feature = "chaos")]
    let stream = crate::chaos::ChaosStream::new(stream);
    Framed::new(stream, FrameCodec::new(MAX_HANDSHAKE_PAYLOAD_SIZE))
}

/// Open a connection to `addr`.
pub async fn connect(addr: SocketAddr, timeout: Duration) -> Result<FrameStream, TransportError> {
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => Ok(framed(stream)),
        Ok(Err(source)) => Err(TransportError::Connect { addr, source }),
        Err(_) => Err(TransportError::Timeout { addr }),
    }
}

/// Accepts incoming connections.
pub struct FrameListener {
    inner: TcpListener,
    local_addr: SocketAddr,
}

impl FrameListener {
    pub async fn bind(addr: SocketAddr) -> Result<Self, TransportError> {
        let listen_error = |source| TransportError::Listen { addr, source };
        let inner = TcpListener::bind(addr).await.map_err(listen_error)?;
        let local_addr = inner.local_addr().map_err(listen_error)?;
        Ok(Self { inner, local_addr })
    }

    /// The address actually bound, with the real port if 0 was requested.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&self) -> io::Result<(FrameStream, SocketAddr)> {
        let (stream, addr) = self.inner.accept().await?;
        Ok((framed(stream), addr))
    }
}

#[cfg(all(test, not(feature = "chaos")))]
mod tests {
    use super::*;
    use ceky_protocol::{Frame, MessageType};
    use futures::{SinkExt, StreamExt};

    const TIMEOUT: Duration = Duration::from_secs(5);

    async fn listener() -> FrameListener {
        FrameListener::bind("127.0.0.1:0".parse().unwrap()).await.unwrap()
    }

    #[tokio::test]
    async fn frames_travel_both_ways() {
        let listener = listener().await;
        let mut client = connect(listener.local_addr(), TIMEOUT).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        let ping = Frame::plain(MessageType::Data, &b"ping"[..]);
        client.send(ping.clone()).await.unwrap();
        assert_eq!(server.next().await.unwrap().unwrap(), ping);

        let pong = Frame::plain(MessageType::Data, &b"pong"[..]);
        server.send(pong.clone()).await.unwrap();
        assert_eq!(client.next().await.unwrap().unwrap(), pong);

        drop(client);
        assert!(server.next().await.is_none());
    }

    #[tokio::test]
    async fn strangers_cannot_send_large_frames() {
        let listener = listener().await;
        let mut client = connect(listener.local_addr(), TIMEOUT).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let big = Frame::plain(MessageType::Handshake, vec![0; MAX_HANDSHAKE_PAYLOAD_SIZE + 1]);
        client.send(big).await.unwrap();
        assert!(server.next().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn connecting_to_a_closed_port_fails() {
        let addr = listener().await.local_addr();
        assert!(matches!(connect(addr, TIMEOUT).await, Err(TransportError::Connect { .. })));
    }
}
