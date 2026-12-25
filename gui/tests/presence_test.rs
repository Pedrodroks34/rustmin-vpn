use rustmin_gui::backend::poller::{poll_once, PollConfig};
use rustmin_gui::backend::wire::{self, IpcCommand};
use rustmin_gui::backend::{ControlSessionPhase, DaemonAvailability};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

async fn respond(listener: UnixListener, response: Option<Value>) {
    let (mut client, _) = listener.accept().await.unwrap();
    let mut greeting = [0; wire::HANDSHAKE_SIZE];
    client.read_exact(&mut greeting).await.unwrap();
    client.write_all(&greeting).await.unwrap();

    assert_eq!(
        client.read_u16_le().await.unwrap(),
        wire::CMD_PRESENCE_SNAPSHOT
    );
    let mut request = vec![0; client.read_u32_le().await.unwrap() as usize];
    client.read_exact(&mut request).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<IpcCommand>(&request).unwrap(),
        IpcCommand::PresenceSnapshot,
    );

    if let Some(response) = response {
        let body = serde_json::to_vec(&response).unwrap();
        client.write_u32_le(body.len() as u32).await.unwrap();
        client.write_all(&body).await.unwrap();
    }
}

fn evidence(rid: u64, presence: &str, channel: &str, route: Option<&str>) -> Value {
    json!({
        "rid": rid, "listed": true, "presence": presence, "channel": channel,
        "route": route, "last_error": null,
    })
}

fn snapshot(peers: Vec<Value>) -> Value {
    json!({ "PresenceSnapshot": {
        "control_session": "SessionActive", "active_network": "bench",
        "powered": true, "peers": peers, "virtual_ip": null, "virtual_mac": null,
        "networks": ["bench"], "plano": null
    } })
}

#[tokio::test]
async fn per_peer_evidence_and_invalidation_after_ipc_loss() {
    let path =
        std::env::temp_dir().join(format!("rustmin-gui-presence-{}.sock", std::process::id()));
    let config = PollConfig {
        path: path.display().to_string(),
        use_mock: false,
        interval: Duration::ZERO,
    };
    let mut events = VecDeque::new();
    let listener = UnixListener::bind(&path).unwrap();
    let daemon = tokio::spawn(respond(
        listener,
        Some(snapshot(vec![
            evidence(1, "unknown", "absent", None),
            evidence(2, "online", "absent", None),
            evidence(3, "unknown", "negotiating", Some("TCP")),
            evidence(4, "unknown", "authenticated", Some("TCP")),
            evidence(5, "online", "authenticated", Some("ENET")),
            evidence(6, "stale", "authenticated", Some("relay")),
            evidence(7, "offline", "reconnecting", Some("relay")),
            evidence(8, "unknown", "failed", None),
        ])),
    ));
    let current = poll_once(&config, &mut events).await;
    daemon.await.unwrap();
    std::fs::remove_file(&path).unwrap();

    assert_eq!(current.phase, ControlSessionPhase::Connected);
    assert_eq!(current.active_network.as_deref(), Some("bench"));
    assert_eq!(current.peers_online, 2);
    assert_eq!(current.peers.len(), 8);
    for (peer, (state, route)) in current.peers.iter().zip([
        ("presence unknown · no channel", None),
        ("online · no channel", None),
        (" · connecting", None),
        ("channel authenticated", Some("TCP")),
        ("channel authenticated", Some("ENET")),
        (
            "presence out of date · channel authenticated",
            Some("relay"),
        ),
        ("offline · reconnecting", None),
        ("channel failed", None),
    ]) {
        assert!(peer.state.contains(state), "{}", peer.state);
        assert_eq!(peer.transport.as_deref(), route);
    }

    let listener = UnixListener::bind(&path).unwrap();
    let daemon = tokio::spawn(respond(listener, None));
    let lost = poll_once(&config, &mut events).await;
    daemon.await.unwrap();
    std::fs::remove_file(&path).unwrap();

    assert_eq!(lost.availability, DaemonAvailability::Unavailable);
    assert_eq!(lost.phase, ControlSessionPhase::Disconnected);
    assert!(lost.active_network.is_none());
    assert!(lost.peers.is_empty());

    let listener = UnixListener::bind(&path).unwrap();
    let silent_daemon = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut greeting = [0; wire::HANDSHAKE_SIZE];
        client.read_exact(&mut greeting).await.unwrap();
        std::future::pending::<()>().await;
    });
    let no_greeting = tokio::time::timeout(Duration::from_secs(5), poll_once(&config, &mut events))
        .await
        .expect("the IPC greeting needs a time limit");
    silent_daemon.abort();
    let _ = silent_daemon.await;
    std::fs::remove_file(&path).unwrap();
    assert_eq!(no_greeting.availability, DaemonAvailability::Unavailable);
    assert_eq!(no_greeting.phase, ControlSessionPhase::Disconnected);
    assert!(no_greeting.active_network.is_none());
    assert!(no_greeting.peers.is_empty());

    let listener = UnixListener::bind(Path::new(&path)).unwrap();
    let daemon = tokio::spawn(respond(
        listener,
        Some(snapshot(vec![evidence(
            4,
            "unknown",
            "authenticated",
            Some("ENET"),
        )])),
    ));
    let new = poll_once(&config, &mut events).await;
    daemon.await.unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(new.availability, DaemonAvailability::Ready);
    assert_eq!(new.peers.len(), 1);
    assert_eq!(new.peers[0].rid, 4);
    assert_eq!(new.peers[0].transport.as_deref(), Some("ENET"));
}
