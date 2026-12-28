//! # ceky-node
//!
//! A complete cekyP2P node to embed in an application.
//!
//! ```no_run
//! use ceky_node::{NodeConfig, NodeEvent, PeerAddress};
//!
//! # async fn example() -> Result<(), ceky_node::NodeError> {
//! let (node, mut events) = ceky_node::start(NodeConfig::new("data/identity.key")).await?;
//! println!("share this with a friend: {}", node.address().await);
//!
//! // Stay connected to a friend, reconnecting whenever needed.
//! let friend: PeerAddress = "ceky:<peer id>@203.0.113.7:9741".parse()?;
//! node.track(friend.clone()).await?;
//!
//! while let Some(event) = events.recv().await {
//!     match event {
//!         NodeEvent::PeerConnected { peer, .. } if peer == friend.peer_id => {
//!             node.send(peer, "hello".into()).await?; // returns once acknowledged
//!         }
//!         NodeEvent::Message { peer, id, body } => {
//!             println!("{}: {}", peer.short(), String::from_utf8_lossy(&body));
//!             node.acknowledge(peer, id).await?;
//!         }
//!         _ => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## How it is put together
//!
//! ```text
//! NodeHandle ──commands──► Core ──events──► application
//!                           ▲ │
//!              messages     │ ▼  one task per connection
//!                          Link  handshake, encryption, keep-alive
//!                           │
//!                 TCP stream or relayed circuit
//! ```
//!
//! `Core` owns all state and never waits for the network. Everything
//! slow (dialing, lookups, handshakes) runs in its own task and reports back.

mod address;
mod circuit;
mod client;
mod config;
mod connect;
mod core;
mod error;
mod event;
mod link;
mod node;
#[cfg(all(test, not(feature = "chaos")))]
mod tests;
#[cfg(all(test, feature = "chaos"))]
mod tests_chaos;

pub use address::PeerAddress;
pub use ceky_crypto::{Identity, PeerId};
pub use ceky_nat::{NatInfo, NatType};
pub use ceky_protocol::transfer::TransferId;
pub use ceky_transfer::{Direction, FailReason, TransferEvent};
pub use config::NodeConfig;
pub use error::NodeError;
pub use event::{NodeEvent, NodeStats, Path, PeerInfo};
pub use node::{NodeHandle, start};

/// Largest message accepted by [`NodeHandle::send`].
pub const MAX_MESSAGE_SIZE: usize = 256 * 1024;
