//! Runs only with `--features chaos`, where connections randomly stall, break
//! and corrupt data.

use crate::*;
use std::collections::HashSet;
use std::time::Duration;
use tokio::time::{sleep, timeout};

const MESSAGES: u32 = 300;

fn config(dir: &tempfile::TempDir) -> NodeConfig {
    let mut config = NodeConfig::new(dir.path().join("identity.key"));
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.detect_nat = false;
    config
}

#[tokio::test]
async fn messages_get_through_a_broken_network() {
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, _alice_events) = start(config(&dir_a)).await.unwrap();
    let (bob, mut events) = start(config(&dir_b)).await.unwrap();
    alice.track(bob.address().await).await.unwrap();

    // What an application does: try again until the message is acknowledged.
    let sender = tokio::spawn({
        let bob = bob.peer_id();
        async move {
            for i in 0..MESSAGES {
                while alice.send(bob, i.to_string().into()).await.is_err() {
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });

    let mut received = HashSet::new();
    let mut disconnects = 0;
    let receive_all = async {
        while received.len() < MESSAGES as usize {
            match events.recv().await.unwrap() {
                NodeEvent::Message { peer, id, body } => {
                    received.insert(body);
                    bob.acknowledge(peer, id).await.unwrap();
                }
                NodeEvent::PeerDisconnected { .. } => disconnects += 1,
                _ => {}
            }
        }
    };
    timeout(Duration::from_secs(120), receive_all).await.expect("messages were lost");
    timeout(Duration::from_secs(30), sender).await.unwrap().unwrap();
    println!("survived {disconnects} disconnects");
}
