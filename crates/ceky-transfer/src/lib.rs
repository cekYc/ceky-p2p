//! # ceky-transfer
//!
//! File transfers between two connected peers.
//!
//! - Nothing is written before the receiving user accepts the offer
//! - Files arrive as `.part` and get their name after the hash matched
//! - An interrupted transfer resumes when the same file is offered again
//! - A sliding window of acknowledged chunks bounds memory on both sides
//!
//! The crate does no networking. [`TransferManager`] consumes the file
//! messages of a peer and emits [`Output`]s for the node to act on.

mod file_name;
mod hash;
mod manager;
mod receive;
mod send;

pub use manager::{Direction, FailReason, Output, TransferEvent, TransferManager};

/// Bytes per chunk. Small enough that chat messages sharing the connection
/// are not held up for long.
pub const CHUNK_SIZE: u32 = 64 * 1024;

/// Chunks in flight without an acknowledgement.
pub(crate) const WINDOW: u32 = 16;
