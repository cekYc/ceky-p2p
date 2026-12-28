//! Payloads of the connection, DHT, data and relay messages.

use crate::DecodeError;
use crate::wire::{Reader, put_addr};
use bytes::{BufMut, Bytes, BytesMut};
use std::net::SocketAddr;

/// Raw PeerId bytes. The typed `PeerId` lives in `ceky-crypto`.
pub type PeerIdBytes = [u8; 32];

/// Describes a node to its peer right after the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Random per process start. A new value means the peer restarted, so
    /// older connections to it are dead.
    pub instance: u64,
    /// Orders the connections opened by the same node. Newer is larger.
    pub sequence: u64,
    /// TCP port the node accepts connections on.
    pub listen_port: u16,
    /// Whether the node forwards traffic between its peers.
    pub relay: bool,
}

impl Hello {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(19);
        buf.put_u64(self.instance);
        buf.put_u64(self.sequence);
        buf.put_u16(self.listen_port);
        buf.put_u8(self.relay as u8);
        buf.freeze()
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        // Trailing bytes are ignored so later versions can add fields.
        let mut r = Reader::new(payload);
        Ok(Self {
            instance: r.u64()?,
            sequence: r.u64()?,
            listen_port: r.u16()?,
            relay: r.u8()? != 0,
        })
    }
}

/// Ask a peer for the nodes it knows that are closest to `target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindNode {
    pub query: u64,
    pub target: PeerIdBytes,
}

impl FindNode {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(40);
        buf.put_u64(self.query);
        buf.put_slice(&self.target);
        buf.freeze()
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        let msg = Self { query: r.u64()?, target: r.array()? };
        r.finish()?;
        Ok(msg)
    }
}

/// One node in a [`FindNodeResp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEntry {
    pub id: PeerIdBytes,
    /// Address to dial, absent when the responder cannot share a useful one.
    pub addr: Option<SocketAddr>,
    /// The responder is connected to this node and willing to relay to it.
    pub relayable: bool,
}

/// Answer to [`FindNode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindNodeResp {
    pub query: u64,
    pub nodes: Vec<NodeEntry>,
}

impl FindNodeResp {
    pub fn encode(&self) -> Bytes {
        let count = self.nodes.len().min(u8::MAX as usize);
        let mut buf = BytesMut::with_capacity(9 + count * 41);
        buf.put_u64(self.query);
        buf.put_u8(count as u8);
        for node in &self.nodes[..count] {
            buf.put_slice(&node.id);
            buf.put_u8(node.relayable as u8 | (node.addr.is_some() as u8) << 1);
            if let Some(addr) = &node.addr {
                put_addr(&mut buf, addr);
            }
        }
        buf.freeze()
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        let query = r.u64()?;
        let count = r.u8()?;
        let mut nodes = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let id = r.array()?;
            let bits = r.u8()?;
            nodes.push(NodeEntry {
                id,
                addr: if bits & 2 != 0 { Some(r.addr()?) } else { None },
                relayable: bits & 1 != 0,
            });
        }
        r.finish()?;
        Ok(Self { query, nodes })
    }
}

/// An application message. `id` is chosen by the sender and echoed in the ack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Data {
    pub id: u64,
    pub body: Bytes,
}

impl Data {
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(8 + self.body.len());
        buf.put_u64(self.id);
        buf.put_slice(&self.body);
        buf.freeze()
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        Ok(Self { id: r.u64()?, body: r.rest() })
    }
}

/// Confirms that the application took the [`Data`] message with this id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataAck {
    pub id: u64,
}

impl DataAck {
    pub fn encode(&self) -> Bytes {
        Bytes::copy_from_slice(&self.id.to_be_bytes())
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        let msg = Self { id: r.u64()? };
        r.finish()?;
        Ok(msg)
    }
}

/// Which leg of a relayed path a [`Relay`] message travels on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayLeg {
    /// Client to relay. `peer` is the destination.
    ToRelay,
    /// Relay to client. `peer` is the origin, vouched for by the relay.
    FromRelay,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayBody {
    /// One encoded frame of the end-to-end encrypted inner connection.
    /// The relay cannot read it.
    Frame(Bytes),
    /// The circuit is gone, or could not be opened.
    Close,
}

/// Traffic between two peers forwarded by a third one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relay {
    pub leg: RelayLeg,
    pub peer: PeerIdBytes,
    /// Chosen by the peer that opens the circuit.
    pub circuit: u64,
    pub body: RelayBody,
}

impl Relay {
    pub fn encode(&self) -> Bytes {
        let body = match &self.body {
            RelayBody::Frame(bytes) => bytes.as_ref(),
            RelayBody::Close => &[],
        };
        let mut buf = BytesMut::with_capacity(41 + body.len());
        let from_relay = self.leg == RelayLeg::FromRelay;
        let close = self.body == RelayBody::Close;
        buf.put_u8(from_relay as u8 | (close as u8) << 1);
        buf.put_slice(&self.peer);
        buf.put_u64(self.circuit);
        buf.put_slice(body);
        buf.freeze()
    }

    pub fn decode(payload: Bytes) -> Result<Self, DecodeError> {
        let mut r = Reader::new(payload);
        let bits = r.u8()?;
        Ok(Self {
            leg: if bits & 1 != 0 { RelayLeg::FromRelay } else { RelayLeg::ToRelay },
            peer: r.array()?,
            circuit: r.u64()?,
            body: if bits & 2 != 0 { RelayBody::Close } else { RelayBody::Frame(r.rest()) },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode, decode, compare, and check that no truncation of the payload panics.
    macro_rules! assert_roundtrip {
        ($ty:ty, $msg:expr) => {{
            let msg: $ty = $msg;
            let bytes = msg.encode();
            assert_eq!(<$ty>::decode(bytes.clone()).unwrap(), msg);
            for len in 0..bytes.len() {
                let _ = <$ty>::decode(bytes.slice(..len));
            }
        }};
    }

    #[test]
    fn messages_roundtrip() {
        assert_roundtrip!(
            Hello,
            Hello { instance: 1, sequence: u64::MAX, listen_port: 9741, relay: true }
        );
        assert_roundtrip!(FindNode, FindNode { query: 7, target: [0xAB; 32] });
        assert_roundtrip!(
            FindNodeResp,
            FindNodeResp {
                query: 7,
                nodes: vec![
                    NodeEntry {
                        id: [1; 32],
                        addr: Some("192.168.1.4:9741".parse().unwrap()),
                        relayable: true,
                    },
                    NodeEntry {
                        id: [2; 32],
                        addr: Some("[2001:db8::1]:80".parse().unwrap()),
                        relayable: false,
                    },
                    NodeEntry { id: [3; 32], addr: None, relayable: true },
                ],
            }
        );
        assert_roundtrip!(Data, Data { id: 3, body: Bytes::from_static("merhaba".as_bytes()) });
        assert_roundtrip!(DataAck, DataAck { id: 3 });
        for leg in [RelayLeg::ToRelay, RelayLeg::FromRelay] {
            for body in [RelayBody::Frame(Bytes::from_static(b"sealed")), RelayBody::Close] {
                assert_roundtrip!(Relay, Relay { leg, peer: [9; 32], circuit: 42, body });
            }
        }
    }

    #[test]
    fn malformed_payloads_are_errors() {
        assert!(FindNode::decode(Bytes::from_static(&[0; 39])).is_err());
        assert_eq!(
            FindNode::decode(Bytes::from_static(&[0; 41])),
            Err(DecodeError::TrailingBytes(1))
        );
        // Announces 200 nodes but carries none.
        let mut lying = vec![0; 8];
        lying.push(200);
        assert!(FindNodeResp::decode(lying.into()).is_err());
    }
}
