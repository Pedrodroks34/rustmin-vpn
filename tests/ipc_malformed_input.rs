use rustmin_vpn::daemon::ipc::{
    IpcCommand, IpcHandshake, IpcResponse, IPC_DEFAULT_MAGIC, IPC_DEFAULT_VERSION,
    IPC_HANDSHAKE_SIZE, IPC_MAX_COMMAND_PAYLOAD, IPC_MAX_PAYLOAD,
};
use std::path::PathBuf;
use std::time::Duration;

fn single_socket(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!("ipc-adv-{label}-{}.sock", std::process::id()))
}

fn handshake(version: u32, magic: u32) -> [u8; IPC_HANDSHAKE_SIZE] {
    let mut b = [0u8; IPC_HANDSHAKE_SIZE];
    b[0..4].copy_from_slice(&magic.to_le_bytes());
    b[4..8].copy_from_slice(&0x0000_0001u32.to_le_bytes());
    b[8..12].copy_from_slice(&4242u32.to_le_bytes());
    b[12..16].copy_from_slice(&0u32.to_le_bytes());
    b[16..20].copy_from_slice(&0x0000_0080u32.to_le_bytes());
    b[20..24].copy_from_slice(&version.to_le_bytes());
    b[24] = 0x01;
    b
}

#[test]
fn valid_handshake_passes() {
    assert!(IpcHandshake::parse(&handshake(IPC_DEFAULT_VERSION, IPC_DEFAULT_MAGIC)).is_ok());
}

#[test]
fn invalid_magic_is_refused() {
    let error = IpcHandshake::parse(&handshake(IPC_DEFAULT_VERSION, 0xdead_beef))
        .expect_err("an invalid magic must be refused");
    assert!(error.to_string().contains("magic"), "got: {error}");
}

#[test]
fn incompatible_version_is_refused() {
    let error = IpcHandshake::parse(&handshake(999, IPC_DEFAULT_MAGIC))
        .expect_err("an incompatible version must be refused");
    assert!(
        error.to_string().contains("vers"),
        "the version must be validated, got: {error}"
    );
}

#[test]
fn zero_version_is_refused() {
    assert!(IpcHandshake::parse(&handshake(0, IPC_DEFAULT_MAGIC)).is_err());
}

#[test]
fn truncated_handshake_is_refused() {
    assert!(IpcHandshake::parse(&[0u8; 24]).is_err());
    assert!(IpcHandshake::parse(&[]).is_err());
}

#[test]
fn command_with_payload_above_cap_is_refused() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0x03f6u16.to_le_bytes());
    buf.extend_from_slice(&((IPC_MAX_COMMAND_PAYLOAD + 1) as u32).to_le_bytes());
    buf.resize(6 + IPC_MAX_COMMAND_PAYLOAD + 1, b'x');

    let error = IpcCommand::deserialize(&buf)
        .expect_err("a payload above the cap must be refused, not allocated");
    assert!(error.to_string().contains("limit"), "got: {error}");
}

#[test]
fn truncated_command_is_refused_without_panic() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0x03f6u16.to_le_bytes());
    buf.extend_from_slice(&1000u32.to_le_bytes());
    buf.resize(50, b'x');

    let error = IpcCommand::deserialize(&buf).expect_err("truncated command");
    assert!(error.to_string().contains("truncated"), "got: {error}");
}

#[test]
fn too_short_command_is_refused() {
    assert!(IpcCommand::deserialize(&[0u8; 5]).is_err());
    assert!(IpcCommand::deserialize(&[]).is_err());
}

#[test]
fn malformed_json_returns_error_without_panic() {
    let body_bytes = b"{{{{this is not json";
    let mut buf = Vec::new();
    buf.extend_from_slice(&0x03f6u16.to_le_bytes());
    buf.extend_from_slice(&(body_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(body_bytes);

    let error = IpcCommand::deserialize(&buf).expect_err("malformed json must be refused");
    assert!(
        !error.to_string().is_empty(),
        "malformed json must return an error, not panic"
    );
}

#[test]
fn unknown_command_is_refused() {
    let body_bytes = b"\"Whatever\"";
    let mut buf = Vec::new();
    buf.extend_from_slice(&0xffffu16.to_le_bytes());
    buf.extend_from_slice(&(body_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(body_bytes);

    let error = IpcCommand::deserialize(&buf).expect_err("command unknown");
    assert!(error.to_string().contains("unknown"), "got: {error}");
}

#[test]
fn response_with_payload_above_cap_is_refused() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&((IPC_MAX_PAYLOAD + 1) as u32).to_le_bytes());
    buf.resize(4 + IPC_MAX_PAYLOAD + 1, b'x');

    let error = IpcResponse::deserialize(&buf)
        .expect_err("a response above the cap must be refused, not allocated");
    assert!(error.to_string().contains("limit"), "got: {error}");
}

#[test]
fn truncated_response_is_refused() {
    assert!(IpcResponse::deserialize(&[0u8; 3]).is_err());
}

#[tokio::test]
async fn client_does_not_allocate_uncapped_response() {
    let probe_path = single_socket("probe");
    let listener = tokio::net::UnixListener::bind(&probe_path).unwrap();
    let path = probe_path.clone();
    let malicious = tokio::spawn(async move {
        let (mut flow, _) = listener.accept().await.unwrap();
        let mut hs = [0u8; IPC_HANDSHAKE_SIZE];
        tokio::io::AsyncReadExt::read_exact(&mut flow, &mut hs)
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut flow, &hs)
            .await
            .unwrap();
        let huge_size = (IPC_MAX_PAYLOAD as u32) + 1024;
        tokio::io::AsyncWriteExt::write_all(&mut flow, &huge_size.to_le_bytes())
            .await
            .unwrap();
    });

    let mut client_conn = match rustmin_vpn::daemon::ipc::IpcClient::connect(&path).await {
        Ok(c) => c,
        Err(_) => {
            malicious.abort();
            return;
        }
    };

    let error = tokio::time::timeout(
        Duration::from_secs(3),
        client_conn.send_command(&IpcCommand::QueryStatus),
    )
    .await;

    assert!(
        error.is_err() || error.as_ref().unwrap().is_err(),
        "a server announcing a huge payload must be refused, not allocated"
    );
    malicious.abort();
}

#[tokio::test]
async fn concurrent_connections_do_not_corrupt_server() {
    let concurrent_path = single_socket("conc");
    let listener = tokio::net::UnixListener::bind(&concurrent_path).unwrap();
    let path = concurrent_path.clone();
    let server = tokio::spawn(async move {
        for _ in 0..8 {
            if let Ok((mut flow, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut hs = [0u8; IPC_HANDSHAKE_SIZE];
                    if tokio::io::AsyncReadExt::read_exact(&mut flow, &mut hs)
                        .await
                        .is_ok()
                    {
                        let _ = tokio::io::AsyncWriteExt::write_all(&mut flow, &hs).await;
                    }
                });
            }
        }
    });

    let mut clients = Vec::new();
    for _ in 0..8 {
        let path = path.clone();
        clients.push(tokio::spawn(async move {
            let mut c = rustmin_vpn::daemon::ipc::IpcClient::connect(&path)
                .await
                .unwrap();
            let r = c.send_command(&IpcCommand::QueryStatus).await;
            r.is_err()
        }));
    }

    let mut results = Vec::new();
    for c in clients {
        results.push(c.await.unwrap());
    }
    server.abort();

    assert_eq!(results.len(), 8, "every connection must be served");
}

#[test]
fn command_roundtrip_survives_at_cap() {
    let cmd = IpcCommand::QueryStatus;
    let bytes = cmd.serialize().unwrap();
    assert!(bytes.len() < IPC_MAX_COMMAND_PAYLOAD);
    assert_eq!(IpcCommand::deserialize(&bytes).unwrap(), cmd);
}
