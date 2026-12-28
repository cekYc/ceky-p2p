//! Minimal STUN client (RFC 5389 Binding requests).
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |0 0|     STUN Message Type     |         Message Length        |
//! |                         Magic Cookie                          |
//! |                   Transaction ID (96 bits)                    |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

use crate::NatError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tracing::debug;

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_SIZE: usize = 20;

type TransactionId = [u8; 12];

/// Public servers run by different operators, resolved through DNS.
const DEFAULT_SERVERS: &[&str] =
    &["stun.l.google.com:19302", "stun.cloudflare.com:3478", "stun1.l.google.com:19302"];

/// Asks STUN servers for the address our packets appear to come from.
pub struct StunClient {
    servers: Vec<String>,
    timeout: Duration,
}

impl Default for StunClient {
    fn default() -> Self {
        Self::new(DEFAULT_SERVERS.iter().map(ToString::to_string).collect())
    }
}

impl StunClient {
    /// Use the given `host:port` servers.
    pub fn new(servers: Vec<String>) -> Self {
        Self { servers, timeout: Duration::from_secs(2) }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Mapped addresses of `socket` as seen by up to `count` servers.
    pub async fn mapped_addrs(&self, socket: &UdpSocket, count: usize) -> Vec<SocketAddr> {
        let mut mapped = Vec::new();
        for server in &self.servers {
            if mapped.len() == count {
                break;
            }
            match tokio::time::timeout(self.timeout, probe(socket, server)).await {
                Ok(Ok(addr)) => mapped.push(addr),
                Ok(Err(e)) => debug!(server, error = %e, "STUN probe failed"),
                Err(_) => debug!(server, "STUN probe timed out"),
            }
        }
        mapped
    }
}

/// Query one server. Waits forever, so callers must apply a timeout.
async fn probe(socket: &UdpSocket, server: &str) -> Result<SocketAddr, NatError> {
    let is_ipv4 = socket.local_addr()?.is_ipv4();
    let server = tokio::net::lookup_host(server)
        .await?
        .find(|addr| addr.is_ipv4() == is_ipv4)
        .ok_or(NatError::NoStunResponse)?;

    let transaction: TransactionId = rand::random();
    socket.send_to(&binding_request(&transaction), server).await?;

    let mut buf = [0u8; 576];
    loop {
        let (len, from) = socket.recv_from(&mut buf).await?;
        // Late answers to earlier probes and unrelated packets are skipped.
        if from == server && buf[..len].get(8..HEADER_SIZE) == Some(&transaction) {
            return parse_binding_response(&buf[..len], &transaction);
        }
    }
}

fn binding_request(transaction: &TransactionId) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HEADER_SIZE);
    msg.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes()); // no attributes
    msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    msg.extend_from_slice(transaction);
    msg
}

fn parse_binding_response(
    data: &[u8],
    transaction: &TransactionId,
) -> Result<SocketAddr, NatError> {
    let malformed = NatError::MalformedStunResponse;
    let u16_at = |i: usize| Some(u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?]));

    if data.len() < HEADER_SIZE {
        return Err(malformed("too short"));
    }
    if u16_at(0) != Some(BINDING_RESPONSE) {
        return Err(malformed("not a binding response"));
    }
    if data[4..8] != MAGIC_COOKIE.to_be_bytes() || &data[8..HEADER_SIZE] != transaction {
        return Err(malformed("wrong transaction"));
    }

    let mut offset = HEADER_SIZE;
    while let (Some(kind), Some(len)) = (u16_at(offset), u16_at(offset + 2)) {
        let start = offset + 4;
        let value = data.get(start..start + len as usize).ok_or(malformed("truncated"))?;
        match kind {
            ATTR_XOR_MAPPED_ADDRESS => return parse_address(value, Some(transaction)),
            ATTR_MAPPED_ADDRESS => return parse_address(value, None),
            _ => offset = start + (len as usize).next_multiple_of(4),
        }
    }
    Err(malformed("no mapped address"))
}

/// Parse a (XOR-)MAPPED-ADDRESS. With `xor`, the address is masked by the
/// magic cookie followed by the transaction id.
fn parse_address(value: &[u8], xor: Option<&TransactionId>) -> Result<SocketAddr, NatError> {
    let mut mask = [0u8; 16];
    if let Some(transaction) = xor {
        mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        mask[4..].copy_from_slice(transaction);
    }
    let [_, family, p0, p1, ip @ ..] = value else {
        return Err(NatError::MalformedStunResponse("short address"));
    };
    let port = u16::from_be_bytes([p0 ^ mask[0], p1 ^ mask[1]]);
    let unmasked: Vec<u8> = ip.iter().zip(mask).map(|(a, b)| a ^ b).collect();
    let ip: IpAddr = match (family, unmasked.as_slice()) {
        (1, &[a, b, c, d, ..]) => Ipv4Addr::new(a, b, c, d).into(),
        (2, bytes) if bytes.len() == 16 => {
            Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap_or_default()).into()
        }
        _ => return Err(NatError::MalformedStunResponse("unknown address family")),
    };
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A STUN server on localhost that reports `mapped` to everyone, after
    /// first sending a stray packet that clients have to ignore.
    pub(crate) async fn fake_server(mapped: SocketAddr) -> String {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = [0u8; 576];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                assert_eq!(len, HEADER_SIZE);
                let transaction: TransactionId = buf[8..20].try_into().unwrap();
                socket.send_to(b"stray", from).await.unwrap();
                socket.send_to(&response(mapped, &transaction, true), from).await.unwrap();
            }
        });
        addr
    }

    fn response(mapped: SocketAddr, transaction: &TransactionId, xor: bool) -> Vec<u8> {
        let mut mask = [0u8; 16];
        if xor {
            mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(transaction);
        }
        let (family, ip) = match mapped.ip() {
            IpAddr::V4(ip) => (1, ip.octets().to_vec()),
            IpAddr::V6(ip) => (2, ip.octets().to_vec()),
        };
        let port = mapped.port().to_be_bytes();
        let mut value = vec![0, family, port[0] ^ mask[0], port[1] ^ mask[1]];
        value.extend(ip.iter().zip(mask).map(|(a, b)| a ^ b));
        let kind = if xor { ATTR_XOR_MAPPED_ADDRESS } else { ATTR_MAPPED_ADDRESS };

        // An unknown 5 byte attribute comes first, padded to 8 bytes.
        let mut attributes = vec![0x80, 0x22, 0, 5, b'c', b'e', b'k', b'y', b'!', 0, 0, 0];
        attributes.extend(kind.to_be_bytes());
        attributes.extend((value.len() as u16).to_be_bytes());
        attributes.extend(value);

        let mut msg = BINDING_RESPONSE.to_be_bytes().to_vec();
        msg.extend((attributes.len() as u16).to_be_bytes());
        msg.extend(MAGIC_COOKIE.to_be_bytes());
        msg.extend(transaction);
        msg.extend(attributes);
        msg
    }

    #[test]
    fn parses_plain_and_masked_addresses() {
        let transaction = [0x5A; 12];
        for addr in ["203.0.113.7:8080", "[2001:db8::7]:443"] {
            let addr: SocketAddr = addr.parse().unwrap();
            for xor in [true, false] {
                let msg = response(addr, &transaction, xor);
                assert_eq!(parse_binding_response(&msg, &transaction).unwrap(), addr);
                assert!(parse_binding_response(&msg, &[0; 12]).is_err());
                for len in 0..msg.len() {
                    assert!(parse_binding_response(&msg[..len], &transaction).is_err());
                }
            }
        }
    }

    #[tokio::test]
    async fn dead_servers_are_skipped() {
        let mapped = "203.0.113.7:8080".parse().unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let servers = vec![silent.local_addr().unwrap().to_string(), fake_server(mapped).await];
        let client = StunClient::new(servers).with_timeout(Duration::from_millis(200));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(client.mapped_addrs(&socket, 2).await, [mapped]);
    }
}
