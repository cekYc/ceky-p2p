//! NAT classification.

use crate::{NatError, StunClient};
use std::fmt;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// What kind of NAT, if any, sits between this node and the internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatType {
    /// The node has a public address.
    None,
    /// The same external address is used for every destination, so a
    /// forwarded port or hole punching can work.
    Cone,
    /// Every destination sees a different external address.
    /// Peers behind such a NAT need a relay.
    Symmetric,
    /// Only one server answered, which is not enough to tell.
    Unknown,
}

impl fmt::Display for NatType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NatType::None => "no NAT",
            NatType::Cone => "cone NAT",
            NatType::Symmetric => "symmetric NAT",
            NatType::Unknown => "unknown NAT",
        })
    }
}

/// Result of [`detect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatInfo {
    pub nat_type: NatType,
    /// Our address as seen from the internet.
    pub external: SocketAddr,
}

/// Compare the external addresses reported by two servers.
pub async fn detect(client: &StunClient, socket: &UdpSocket) -> Result<NatInfo, NatError> {
    let mapped = client.mapped_addrs(socket, 2).await;
    let external = *mapped.first().ok_or(NatError::NoStunResponse)?;
    Ok(NatInfo { nat_type: classify(is_local_ip(external).await, &mapped), external })
}

fn classify(is_local_ip: bool, mapped: &[SocketAddr]) -> NatType {
    match mapped {
        _ if is_local_ip => NatType::None,
        [first, second, ..] if first == second => NatType::Cone,
        [_, _, ..] => NatType::Symmetric,
        _ => NatType::Unknown,
    }
}

/// Whether the address belongs to one of our own interfaces. A socket can
/// only be bound to a local address, which makes binding a portable test.
async fn is_local_ip(addr: SocketAddr) -> bool {
    UdpSocket::bind((addr.ip(), 0)).await.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stun::tests::fake_server;

    async fn detect_with(mapped: &[&str]) -> Result<NatInfo, NatError> {
        let mut servers = Vec::new();
        for addr in mapped {
            servers.push(fake_server(addr.parse().unwrap()).await);
        }
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        detect(&StunClient::new(servers), &socket).await
    }

    #[tokio::test]
    async fn classifies_by_comparing_two_servers() {
        let same = detect_with(&["203.0.113.7:1000", "203.0.113.7:1000"]).await.unwrap();
        assert_eq!(same.nat_type, NatType::Cone);
        assert_eq!(same.external, "203.0.113.7:1000".parse().unwrap());

        // Only the port differs, which already means "one mapping per destination".
        let port = detect_with(&["203.0.113.7:1000", "203.0.113.7:1001"]).await.unwrap();
        assert_eq!(port.nat_type, NatType::Symmetric);

        let single = detect_with(&["203.0.113.7:1000"]).await.unwrap();
        assert_eq!(single.nat_type, NatType::Unknown);

        let public = detect_with(&["127.0.0.1:1000", "127.0.0.1:1000"]).await.unwrap();
        assert_eq!(public.nat_type, NatType::None);

        assert!(matches!(detect_with(&[]).await, Err(NatError::NoStunResponse)));
    }
}
