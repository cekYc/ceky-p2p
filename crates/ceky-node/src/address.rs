//! Addresses of peers.

use crate::NodeError;
use ceky_crypto::PeerId;
use std::fmt;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::str::FromStr;

/// Everything needed to contact a peer, as a string people can share:
///
/// ```text
/// ceky:<peer id>@<ip:port>,<ip:port>
/// ```
///
/// The addresses are only hints. The peer id alone is enough when both sides
/// are part of the same network. The prefix may be left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAddress {
    pub peer_id: PeerId,
    pub addrs: Vec<SocketAddr>,
}

impl From<PeerId> for PeerAddress {
    fn from(peer_id: PeerId) -> Self {
        Self { peer_id, addrs: Vec::new() }
    }
}

impl fmt::Display for PeerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ceky:{}", self.peer_id)?;
        for (i, addr) in self.addrs.iter().enumerate() {
            write!(f, "{}{addr}", if i == 0 { '@' } else { ',' })?;
        }
        Ok(())
    }
}

impl FromStr for PeerAddress {
    type Err = NodeError;

    fn from_str(s: &str) -> Result<Self, NodeError> {
        let s = s.trim();
        let s = s.strip_prefix("ceky:").unwrap_or(s);
        let (id, addrs) = s.split_once('@').unwrap_or((s, ""));
        let peer_id = id
            .parse()
            .map_err(|_| NodeError::InvalidAddress("the peer ID must be 64 hex characters"))?;
        let addrs = addrs
            .split(',')
            .filter(|addr| !addr.is_empty())
            .map(|addr| addr.parse())
            .collect::<Result<_, _>>()
            .map_err(|_| NodeError::InvalidAddress("expected ip:port after the @"))?;
        Ok(Self { peer_id, addrs })
    }
}

/// Address other machines on the local network can use for a listener.
pub(crate) fn local_addr(listen: SocketAddr) -> Option<SocketAddr> {
    if !listen.ip().is_unspecified() {
        return Some(listen);
    }
    // Connecting a UDP socket sends nothing, it only makes the system choose
    // the interface that leads outside.
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    Some(SocketAddr::new(ip, listen.port()))
}

/// How far an address reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Scope {
    Machine,
    LocalNetwork,
    Internet,
}

pub(crate) fn scope(ip: IpAddr) -> Scope {
    let (loopback, local) = match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            let carrier_nat = a == 100 && (64..128).contains(&b);
            (ip.is_loopback(), ip.is_private() || ip.is_link_local() || carrier_nat)
        }
        IpAddr::V6(ip) => (ip.is_loopback(), ip.is_unique_local() || ip.is_unicast_link_local()),
    };
    match (loopback, local) {
        (true, _) => Scope::Machine,
        (_, true) => Scope::LocalNetwork,
        _ => Scope::Internet,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "d647303843f55d2fe0a1b2c3d4e5f60718293a4b5c6d7e8f9012345678abcdef";

    #[test]
    fn addresses_roundtrip() {
        for text in [
            format!("ceky:{ID}"),
            format!("ceky:{ID}@192.168.1.5:9741"),
            format!("ceky:{ID}@192.168.1.5:9741,[2001:db8::1]:9741"),
        ] {
            assert_eq!(text.parse::<PeerAddress>().unwrap().to_string(), text);
        }
        let bare: PeerAddress = format!("  {ID}\n").parse().unwrap();
        assert_eq!(bare, PeerAddress::from(ID.parse::<PeerId>().unwrap()));
    }

    #[test]
    fn typos_are_explained() {
        for bad in ["", "ceky:", "hello", "192.168.1.5:9741", &ID[1..], "ceky:ğğğ"] {
            let error = bad.parse::<PeerAddress>().unwrap_err().to_string();
            assert!(error.contains("64 hex"), "{bad}: {error}");
        }
        let error = format!("{ID}@home").parse::<PeerAddress>().unwrap_err().to_string();
        assert!(error.contains("ip:port"), "{error}");
    }

    #[test]
    fn scopes() {
        for (ip, expected) in [
            ("127.0.0.1", Scope::Machine),
            ("::1", Scope::Machine),
            ("::ffff:127.0.0.1", Scope::Machine),
            ("192.168.1.5", Scope::LocalNetwork),
            ("100.64.0.1", Scope::LocalNetwork),
            ("fd00::1", Scope::LocalNetwork),
            ("8.8.8.8", Scope::Internet),
            ("2001:4860:4860::8888", Scope::Internet),
        ] {
            assert_eq!(scope(ip.parse().unwrap()), expected, "{ip}");
        }
    }
}
