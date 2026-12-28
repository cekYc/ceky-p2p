//! # ceky-transport
//!
//! TCP connections that carry [`Frame`](ceky_protocol::Frame)s.
//!
//! This layer only moves frames. Authentication, encryption and keep-alives
//! belong to the connection logic in `ceky-node`.

#[cfg(feature = "chaos")]
pub mod chaos;
pub mod tcp;

pub use tcp::{FrameListener, FrameStream, connect};

use std::net::SocketAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("cannot listen on {addr}: {source}")]
    Listen { addr: SocketAddr, source: std::io::Error },

    #[error("cannot connect to {addr}: {source}")]
    Connect { addr: SocketAddr, source: std::io::Error },

    #[error("connecting to {addr} timed out")]
    Timeout { addr: SocketAddr },
}
