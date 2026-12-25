use rustmin_gui::backend::client::{send_once, ClientError};
use rustmin_gui::backend::wire::{self, IpcCommand, IpcResponse};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

async fn respond_once(listener: UnixListener, response: Value) {
    let (mut client, _) = listener.accept().await.unwrap();
    let mut greeting = [0; wire::HANDSHAKE_SIZE];
    client.read_exact(&mut greeting).await.unwrap();
    client.write_all(&greeting).await.unwrap();

    assert_eq!(
        client.read_u16_le().await.unwrap(),
        wire::CMD_CONNECT_PEER_VIA_BROKER,
        "the GUI must use the same command id as the daemon (0x0409)"
    );
    let mut request = vec![0; client.read_u32_le().await.unwrap() as usize];
    client.read_exact(&mut request).await.unwrap();
    let body = serde_json::from_slice::<Value>(&request).unwrap();
    assert_eq!(
        body,
        json!({ "ConectarParViaBroker": { "rid": 4242 } }),
        "the request must have the form that the daemon decodes"
    );

    let response_body = serde_json::to_vec(&response).unwrap();
    client
        .write_u32_le(response_body.len() as u32)
        .await
        .unwrap();
    client.write_all(&response_body).await.unwrap();
}

#[tokio::test]
async fn connect_peer_asks_the_daemon_for_the_broker_path() {
    let path =
        std::env::temp_dir().join(format!("rustmin-gui-connect-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let daemon = tokio::spawn(respond_once(
        listener,
        json!({ "Success": { "message": "connected to peer 4242" } }),
    ));
    let response = send_once(&path, &IpcCommand::ConnectPeerViaBroker { rid: 4242 })
        .await
        .unwrap();
    daemon.await.unwrap();
    std::fs::remove_file(&path).unwrap();
    match response {
        IpcResponse::Success { message } => {
            assert!(message.contains("4242"), "got: {message}");
        }
        other => panic!("unexpected answer: {other:?}"),
    }
}

#[tokio::test]
async fn daemon_refusal_reaches_the_gui_with_code() {
    let path = std::env::temp_dir().join(format!(
        "rustmin-gui-connect-error-{}.sock",
        std::process::id()
    ));
    let listener = UnixListener::bind(&path).unwrap();
    let daemon = tokio::spawn(respond_once(
        listener,
        json!({ "Error": { "code": 503, "message": "the data plane is not running" } }),
    ));
    let error = send_once(&path, &IpcCommand::ConnectPeerViaBroker { rid: 4242 })
        .await
        .expect_err("the daemon refused the request");
    daemon.await.unwrap();
    std::fs::remove_file(&path).unwrap();
    match error {
        ClientError::Daemon { code, message } => {
            assert_eq!(code, 503);
            assert!(message.contains("data plane"), "got: {message}");
        }
        other => panic!("expected an error of the daemon: {other:?}"),
    }
}
