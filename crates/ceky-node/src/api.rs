//! HTTP and WebSocket API for controlling the node from other programs.
//!
//! Listens on localhost only. Every request needs the API key as a bearer
//! token, so neither other local users nor web pages can use it.

use crate::monitor::Monitor;
use anyhow::{Context, Result};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{StatusCode, header::AUTHORIZATION};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ceky_node::{NodeError, PeerAddress, PeerId, TransferId};
use serde::Deserialize;
use serde_json::{Value, json};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;
use tracing::{error, info};

type Api = State<Arc<Monitor>>;
type ApiResult = Result<Json<Value>, ApiError>;

/// Bind the API port. The returned future runs the server.
pub async fn serve(
    port: u16,
    key: String,
    monitor: Arc<Monitor>,
) -> Result<impl Future<Output = ()>> {
    let expected: Arc<str> = format!("Bearer {key}").into();
    let app = Router::new()
        .route("/api/status", get(status))
        .route("/api/metrics", get(metrics))
        .route("/api/peers", get(peers))
        .route("/api/peers/connect", post(connect))
        .route("/api/messages/send", post(send_message))
        .route("/api/transfers/send", post(send_file))
        .route("/api/transfers/accept", post(accept_file))
        .route("/api/transfers/cancel", post(cancel_file))
        .route("/ws/events", get(events))
        .layer(middleware::from_fn_with_state(expected, authorize))
        .with_state(monitor);

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot open the API on {addr}"))?;
    info!("HTTP API on http://{addr}");
    Ok(async move {
        if let Err(e) = axum::serve(listener, app).await {
            error!(error = %e, "HTTP API stopped");
        }
    })
}

async fn authorize(State(expected): State<Arc<str>>, request: Request, next: Next) -> Response {
    let given = request.headers().get(AUTHORIZATION).map_or(&[][..], |value| value.as_bytes());
    if !constant_time_eq(given, expected.as_bytes()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

/// Compare without revealing through timing how much of the key was right.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// Errors are returned as `{"error": "..."}` with a fitting status code.
struct ApiError(StatusCode, String);

impl From<NodeError> for ApiError {
    fn from(e: NodeError) -> Self {
        let status = match e {
            NodeError::UnknownTransfer => StatusCode::NOT_FOUND,
            NodeError::NotConnected | NodeError::Unreachable => StatusCode::CONFLICT,
            NodeError::NotAcknowledged => StatusCode::GATEWAY_TIMEOUT,
            NodeError::Stopped => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        };
        Self(status, e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

fn parse<T: FromStr>(value: &str, what: &str) -> Result<T, ApiError> {
    value
        .parse()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, format!("invalid {what}: {value:?}")))
}

async fn status(State(monitor): Api) -> ApiResult {
    let stats = monitor.node.stats().await?;
    Ok(Json(json!({
        "peer_id": monitor.node.peer_id().to_string(),
        "address": monitor.node.address().await.to_string(),
        "tcp_addr": monitor.node.listen_addr().to_string(),
        "active_connections": stats.peers.len(),
        "known_nodes": stats.known_nodes,
        "nat": stats.nat.map(|nat| nat.nat_type.to_string()),
        "external_ip": stats.nat.map(|nat| nat.external.ip().to_string()),
    })))
}

async fn metrics(State(monitor): Api) -> ApiResult {
    let stats = monitor.node.stats().await?;
    let transfers: Vec<_> = monitor
        .transfers()
        .into_iter()
        .map(|(id, t)| {
            json!({
                "id": id, "file_name": t.name, "sending": t.sending,
                "done": t.done, "total": t.total,
            })
        })
        .collect();
    Ok(Json(json!({
        "tx_bytes": stats.bytes_sent,
        "rx_bytes": stats.bytes_received,
        "relayed_circuits": stats.relayed_circuits,
        "transfers": transfers,
    })))
}

async fn peers(State(monitor): Api) -> ApiResult {
    let stats = monitor.node.stats().await?;
    let to_json = |info: &ceky_node::PeerInfo| {
        json!({
            "peer_id": info.peer.to_string(),
            "path": info.path.to_string(),
            "direct": info.path.is_direct(),
        })
    };
    Ok(Json(stats.peers.iter().map(to_json).collect()))
}

#[derive(Deserialize)]
struct ConnectRequest {
    /// `ip:port` of a node, or a peer address / peer id.
    peer_addr: String,
}

/// Connecting happens in the background and is reported as an event.
async fn connect(
    State(monitor): Api,
    Json(request): Json<ConnectRequest>,
) -> Result<StatusCode, ApiError> {
    if let Ok(addr) = request.peer_addr.parse::<SocketAddr>() {
        monitor.node.add_seed(addr).await?;
    } else {
        monitor.node.track(request.peer_addr.parse::<PeerAddress>()?).await?;
    }
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
struct MessageRequest {
    peer: String,
    message: String,
}

/// Returns once the other side has confirmed the message.
async fn send_message(State(monitor): Api, Json(request): Json<MessageRequest>) -> ApiResult {
    let peer: PeerId = parse(&request.peer, "peer id")?;
    monitor.node.send(peer, request.message.into()).await?;
    Ok(Json(json!({ "delivered": true })))
}

#[derive(Deserialize)]
struct FileRequest {
    peer: String,
    file_path: PathBuf,
}

async fn send_file(State(monitor): Api, Json(request): Json<FileRequest>) -> ApiResult {
    let peer: PeerId = parse(&request.peer, "peer id")?;
    let id = monitor.node.send_file(peer, request.file_path).await?;
    Ok(Json(json!({ "id": id.to_string() })))
}

#[derive(Deserialize)]
struct TransferRequest {
    peer: String,
    id: String,
}

async fn accept_file(
    State(monitor): Api,
    Json(request): Json<TransferRequest>,
) -> Result<StatusCode, ApiError> {
    let id: TransferId = parse(&request.id, "transfer id")?;
    monitor.node.accept_file(parse(&request.peer, "peer id")?, id).await?;
    Ok(StatusCode::ACCEPTED)
}

async fn cancel_file(
    State(monitor): Api,
    Json(request): Json<TransferRequest>,
) -> Result<StatusCode, ApiError> {
    let id: TransferId = parse(&request.id, "transfer id")?;
    monitor.node.cancel_file(parse(&request.peer, "peer id")?, id).await?;
    Ok(StatusCode::ACCEPTED)
}

async fn events(State(monitor): Api, upgrade: WebSocketUpgrade) -> Response {
    upgrade.on_upgrade(move |socket| forward_events(socket, monitor))
}

async fn forward_events(mut socket: WebSocket, monitor: Arc<Monitor>) {
    let mut events = monitor.subscribe();
    let welcome = json!({ "event": "connected", "peer_id": monitor.node.peer_id().to_string() });
    if socket.send(Message::text(welcome.to_string())).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(event) => {
                    if socket.send(Message::text(event.to_string())).await.is_err() {
                        return;
                    }
                }
                // The client was too slow and missed some events.
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
            // Notices when the client goes away.
            incoming = socket.recv() => if !matches!(incoming, Some(Ok(_))) {
                return;
            },
        }
    }
}
