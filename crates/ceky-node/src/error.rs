//! Errors returned to the application.

use ceky_crypto::CryptoError;
use ceky_transport::TransportError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("identity: {0}")]
    Identity(#[source] CryptoError),

    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error("the connection was refused or broke during the handshake: {0}")]
    Handshake(String),

    #[error("a different node answered at this address")]
    UnexpectedPeer,

    #[error("this is the node itself")]
    IsSelf,

    #[error("the node has reached its connection limit")]
    TooManyConnections,

    #[error("the peer cannot be reached right now")]
    Unreachable,

    #[error("not connected to the peer")]
    NotConnected,

    #[error("the peer did not confirm the message in time")]
    NotAcknowledged,

    #[error("the message is larger than {} bytes", crate::MAX_MESSAGE_SIZE)]
    MessageTooLarge,

    #[error("no such transfer")]
    UnknownTransfer,

    #[error("invalid peer address: {0}")]
    InvalidAddress(&'static str),

    #[error("{0}")]
    File(#[from] std::io::Error),

    #[error("the node has been shut down")]
    Stopped,
}
