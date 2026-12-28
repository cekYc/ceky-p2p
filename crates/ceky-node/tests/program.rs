//! Runs the real `ceky-node` program and talks to it through its API.
#![cfg(feature = "cli")]

use futures::StreamExt;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const KEY: &str = "secret123";

type Events = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Program {
    child: Child,
    dir: TempDir,
    client: Client,
    api_port: u16,
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

impl Program {
    async fn start(args: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let api_port = free_port();
        let child = Command::new(env!("CARGO_BIN_EXE_ceky-node"))
            .current_dir(dir.path())
            .args(["--daemon", "--skip-nat", "--tcp-addr", "127.0.0.1:0"])
            .args(["--api-key", KEY, "--api-port", &api_port.to_string()])
            .args(args)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let program = Self { child, dir, client: Client::new(), api_port };
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", api_port)).await.is_ok() {
                return program;
            }
            sleep(Duration::from_millis(100)).await;
        }
        panic!("the API did not come up");
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.api_port)
    }

    async fn get(&self, path: &str) -> Value {
        let request = self.client.get(self.url(path)).bearer_auth(KEY);
        request.send().await.unwrap().json().await.unwrap()
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let request = self.client.post(self.url(path)).bearer_auth(KEY).json(&body);
        let response = request.send().await.unwrap();
        (response.status(), response.json().await.unwrap_or_default())
    }

    async fn events(&self) -> Events {
        let url = format!("ws://127.0.0.1:{}/ws/events", self.api_port);
        let mut request = url.into_client_request().unwrap();
        let token = format!("Bearer {KEY}").parse().unwrap();
        request.headers_mut().insert("Authorization", token);
        tokio_tungstenite::connect_async(request).await.unwrap().0
    }

    async fn peer_id(&self) -> String {
        self.get("/api/status").await["peer_id"].as_str().unwrap().to_owned()
    }
}

async fn wait_for(events: &mut Events, name: &str) -> Value {
    timeout(Duration::from_secs(20), async {
        loop {
            let message = events.next().await.unwrap().unwrap();
            let event: Value = serde_json::from_str(message.to_text().unwrap()).unwrap();
            if event["event"] == name {
                return event;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {name} event"))
}

#[tokio::test]
async fn the_api_requires_the_key() {
    let node = Program::start(&[]).await;
    let status = node.url("/api/status");
    let without = node.client.get(&status).send().await.unwrap();
    assert_eq!(without.status(), StatusCode::UNAUTHORIZED);
    let wrong = node.client.get(&status).bearer_auth("secret124").send().await.unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let url = format!("ws://127.0.0.1:{}/ws/events", node.api_port);
    assert!(tokio_tungstenite::connect_async(url).await.is_err());
    assert_eq!(node.peer_id().await.len(), 64);
}

#[tokio::test]
async fn two_programs_exchange_messages_and_files() {
    let alice = Program::start(&[]).await;
    let bob = Program::start(&[]).await;
    let (alice_id, bob_id) = (alice.peer_id().await, bob.peer_id().await);
    let (mut alice_events, mut bob_events) = (alice.events().await, bob.events().await);

    let address = bob.get("/api/status").await["address"].clone();
    let (status, _) = alice.post("/api/peers/connect", json!({ "peer_addr": address })).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(wait_for(&mut alice_events, "peer_connected").await["peer"], bob_id);
    assert_eq!(alice.get("/api/peers").await[0]["direct"], true);

    let message = json!({ "peer": bob_id, "message": "günaydın" });
    let (status, answer) = alice.post("/api/messages/send", message).await;
    assert_eq!((status, answer), (StatusCode::OK, json!({ "delivered": true })));
    let event = wait_for(&mut bob_events, "message_received").await;
    assert_eq!((&event["peer"], &event["message"]), (&json!(alice_id), &json!("günaydın")));

    let file = alice.dir.path().join("notes.txt");
    std::fs::write(&file, "some notes").unwrap();
    let request = json!({ "peer": bob_id, "file_path": file });
    assert_eq!(alice.post("/api/transfers/send", request).await.0, StatusCode::OK);
    let offer = wait_for(&mut bob_events, "file_offer_received").await;
    let accept = json!({ "peer": alice_id, "id": offer["id"] });
    assert_eq!(bob.post("/api/transfers/accept", accept).await.0, StatusCode::ACCEPTED);
    let done = wait_for(&mut bob_events, "transfer_completed").await;
    let saved = bob.dir.path().join(done["path"].as_str().unwrap());
    assert_eq!(std::fs::read_to_string(saved).unwrap(), "some notes");
}

#[tokio::test]
async fn mistakes_get_helpful_answers() {
    let node = Program::start(&[]).await;
    let (status, answer) = node.post("/api/peers/connect", json!({ "peer_addr": "bob" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(answer["error"].as_str().unwrap().contains("64 hex"));
    let message = json!({ "peer": "ab".repeat(32), "message": "hi" });
    let (status, _) = node.post("/api/messages/send", message).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

/// A swarm in which every node only knows the first one.
#[tokio::test]
async fn a_swarm_forms_around_one_seed() {
    let seed = Program::start(&[]).await;
    let addr = seed.get("/api/status").await["tcp_addr"].as_str().unwrap().to_owned();
    let mut nodes = Vec::new();
    for _ in 0..5 {
        nodes.push(Program::start(&["--seeds", &addr]).await);
    }

    // A message from the first to the last node, by peer id alone.
    let last = nodes[4].peer_id().await;
    let mut events = nodes[4].events().await;
    nodes[0].post("/api/peers/connect", json!({ "peer_addr": last })).await;
    timeout(Duration::from_secs(30), async {
        let message = json!({ "peer": last, "message": "hello swarm" });
        while nodes[0].post("/api/messages/send", message.clone()).await.0 != StatusCode::OK {
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the nodes did not find each other");
    assert_eq!(wait_for(&mut events, "message_received").await["message"], "hello swarm");
}
