<div align="center">

# 🌐 cekyP2P

**A peer-to-peer network stack built from scratch in Rust.**

No libp2p, no QUIC. A small encrypted protocol, a DHT, relaying and file transfer.

[![Rust](https://img.shields.io/badge/Rust-1.95+-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

</div>

---

cekyP2P connects programs by **who** they are instead of **where** they are. Every node has a
PeerId derived from its key. Give a node the PeerId of another one and it will find it, connect,
encrypt everything, and reconnect whenever the connection is lost.

[CekyChat](https://github.com/cekYc/CekyChat) is a messenger built on it.

## Use it in your application

```toml
[dependencies]
ceky-node = { git = "https://github.com/cekYc/ceky-p2p.git", default-features = false }
```

```rust
use ceky_node::{NodeConfig, NodeEvent, PeerAddress};

let (node, mut events) = ceky_node::start(NodeConfig::new("identity.key")).await?;
println!("my address: {}", node.address().await); // ceky:<peer id>@<ip:port>

// Stay connected to a friend. The PeerId alone is enough if both are in the same network.
let friend: PeerAddress = "ceky:d6473038...@203.0.113.7:9741".parse()?;
node.track(friend).await?;

while let Some(event) = events.recv().await {
    match event {
        NodeEvent::PeerConnected { peer, path } => {
            node.send(peer, "hello".into()).await?; // returns once acknowledged
        }
        NodeEvent::Message { peer, id, body } => {
            // Store it, then confirm. Unconfirmed messages are reported to the sender.
            node.acknowledge(peer, id).await?;
        }
        _ => {}
    }
}
```

## Run a node

```bash
cargo run --release --bin ceky-node
```

This opens a dashboard with connections, traffic and logs. Press `q` to quit.

| Option | Meaning | Default |
|---|---|---|
| `-t, --tcp-addr <ADDR>` | Address to accept connections on | `0.0.0.0:9741` |
| `-s, --seeds <ADDR,...>` | Nodes to join the network through | |
| `-k, --key-file <FILE>` | Identity, created on first start | `identity.key` |
| `--download-dir <DIR>` | Where accepted files go | `downloads` |
| `--no-relay` | Do not forward traffic for others | |
| `--skip-nat` | Do not contact STUN servers | |
| `--daemon` | Log to the console, no dashboard | |
| `--api-key <KEY>` | Enable the HTTP API (or set `CEKY_API_KEY`) | off |
| `--api-port <PORT>` | Port of the API on localhost | `9743` |
| `-c, --config <FILE>` | Config file | `ceky.toml` |

The same settings can be placed in `ceky.toml`. Command line options win.

```toml
[network]
tcp_addr = "0.0.0.0:9741"
max_connections = 1024
relay = true
skip_nat = false

[bootstrap]
seeds = ["203.0.113.7:9741"]

[node]
key_file = "identity.key"
download_dir = "downloads"
log_level = "info"

[api]
port = 9743
key = "choose-a-long-random-key"
```

### Connecting people across the internet

Two nodes on the same network connect directly. Across the internet at least one of these is needed:

- One side forwards TCP port 9741 in its router, or has a public IP
- Both sides use a common **seed**: any machine with a public IP that runs `ceky-node --daemon`

A seed introduces its nodes to each other, and relays between those that cannot connect directly.
Relayed traffic is encrypted end to end, so the seed learns who talks to whom but not what they say.

### HTTP API

Available on `127.0.0.1` once a key is set. Send it as `Authorization: Bearer <KEY>`.

| Request | Body |
|---|---|
| `GET /api/status`, `/api/peers`, `/api/metrics` | |
| `POST /api/peers/connect` | `{"peer_addr": "<ip:port, peer id or ceky: address>"}` |
| `POST /api/messages/send` | `{"peer": "<peer id>", "message": "..."}` |
| `POST /api/transfers/send` | `{"peer": "<peer id>", "file_path": "..."}` |
| `POST /api/transfers/accept`, `/cancel` | `{"peer": "<peer id>", "id": "<transfer id>"}` |
| `GET /ws/events` (WebSocket) | Events as JSON |

## How it works

```
┌─────────────────────────────────────────────────────────────┐
│ ceky-node       state, reconnecting, lookups, relaying, API │
├───────────────┬───────────────┬──────────────┬──────────────┤
│ ceky-transfer │ ceky-dht      │ ceky-nat     │ ceky-crypto  │
│ files         │ routing table │ STUN         │ identity     │
│ resume        │ lookups       │ relay limits │ Noise XX     │
├───────────────┴───────────────┴──────────────┴──────────────┤
│ ceky-transport  framed TCP      ceky-protocol  wire format  │
└─────────────────────────────────────────────────────────────┘
```

**Identity.** `PeerId = SHA-256(Ed25519 public key)`. The key file *is* the identity: keep it
private, and keep a backup.

**Connection.** Both sides run a `Noise_XX_25519_ChaChaPoly_SHA256` handshake and prove inside it
that they own their PeerId. Afterwards every message is encrypted with ChaCha20-Poly1305, with
forward secrecy and replay protection. The tests check the handshake against the independent
[`snow`](https://crates.io/crates/snow) implementation. The code has not been audited.

**Finding peers.** An iterative Kademlia lookup asks the nodes closest to a PeerId. Known addresses,
lookup results and relays are tried in parallel, direct connections being preferred. A better path
found later replaces the current one without interrupting it.

**Delivery.** `send` succeeds only after the receiving application has acknowledged the message.
Keep-alives detect dead connections within 30 seconds.

**Files.** Nothing is written before the user accepts. Names from the network are stripped of any
path. Data is verified by hash, and an interrupted transfer resumes when the file is offered again.

### Wire format

```
┌─────────┬─────────┬──────┬───────┬─────────────┬────────────┬────────┬─────────┐
│ Magic   │ Version │ Type │ Flags │ Payload len │ Request ID │ CRC32C │ Payload │
│ 0xCE4B  │ 2       │      │       │             │            │        │ ≤ 1 MiB │
│ 2 B     │ 1 B     │ 1 B  │ 1 B   │ 4 B         │ 8 B        │ 4 B    │         │
└─────────┴─────────┴──────┴───────┴─────────────┴────────────┴────────┴─────────┘
```

For encrypted frames the request ID is the nonce. Peers that have not authenticated may send at most
1 KiB per frame. Version 2 is not compatible with version 1.

### Not connected yet

These parts exist as tested libraries, but `ceky-node` does not use them:

- `ceky-nat::hole_punch`: UDP hole punching. Connections run over TCP, NATs are handled by relaying
- `ceky-dht::storage`: persistent key-value store. The DHT currently only finds nodes
- `ceky-dht::supernode`: rating of long-lived nodes. Every node relays unless told otherwise

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets

# Connections that randomly stall, break and corrupt data
cargo test -p ceky-node --no-default-features --features chaos
```

## License

[MIT](LICENSE) — ceky © 2026
