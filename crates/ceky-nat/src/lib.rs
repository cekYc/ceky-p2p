//! # ceky-nat
//!
//! Finding out how reachable this node is, and helping peers that are not.
//!
//! - [`stun`]: ask public servers how our traffic looks from outside
//! - [`detection`]: classify the NAT from those answers
//! - [`relay`]: limits and bookkeeping for traffic forwarded between peers
//! - [`hole_punch`]: UDP hole punching primitive. The node does not use it
//!   yet, since its connections run over TCP

pub mod detection;
pub mod hole_punch;
pub mod relay;
pub mod stun;

pub use detection::{NatInfo, NatType, detect};
pub use hole_punch::HolePuncher;
pub use relay::{RelayLimits, RelayRefused, RelayTable};
pub use stun::StunClient;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NatError {
    #[error("malformed STUN response: {0}")]
    MalformedStunResponse(&'static str),

    #[error("no STUN server answered")]
    NoStunResponse,

    #[error("hole punch failed: {reason}")]
    HolePunchFailed { reason: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
