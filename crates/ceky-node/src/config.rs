//! Node configuration.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// Port nodes listen on unless told otherwise.
pub const DEFAULT_PORT: u16 = 9741;

#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// TCP address to accept connections on. Port 0 picks a free one.
    pub listen: SocketAddr,
    /// Identity file, created on first start.
    pub key_file: PathBuf,
    /// Well-known nodes used to join the network. The node stays connected
    /// to them.
    pub seeds: Vec<SocketAddr>,
    /// Where accepted files are saved.
    pub download_dir: PathBuf,
    /// Connections open at the same time.
    pub max_connections: usize,
    /// Forward (still encrypted) traffic between two connected peers that
    /// cannot reach each other.
    pub relay: bool,
    /// Ask public STUN servers for our external address.
    pub detect_nat: bool,
    /// Interval of keep-alive messages. A peer that stays silent for three
    /// intervals is considered gone.
    pub keepalive: Duration,
    /// Pretend that nobody can connect to this node.
    #[cfg(test)]
    pub(crate) behind_nat: bool,
}

impl NodeConfig {
    /// Defaults with the given identity file.
    pub fn new(key_file: impl Into<PathBuf>) -> Self {
        Self {
            listen: (Ipv4Addr::UNSPECIFIED, DEFAULT_PORT).into(),
            key_file: key_file.into(),
            seeds: Vec::new(),
            download_dir: "downloads".into(),
            max_connections: 1024,
            relay: true,
            detect_nat: true,
            keepalive: Duration::from_secs(10),
            #[cfg(test)]
            behind_nat: false,
        }
    }
}
