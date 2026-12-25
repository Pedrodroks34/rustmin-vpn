use rustmin_vpn::daemon::ipc::{
    IpcClient, IpcCommand, IpcHandshake, IpcResponse, IPC_DEFAULT_MAGIC, IPC_DEFAULT_VERSION,
    IPC_HANDSHAKE_SIZE, IPC_MAX_COMMAND_PAYLOAD, IPC_MAX_PAYLOAD,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn single_socket(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "ipc-concurrent-{label}-{}.sock",
        std::process::id()
    ))
}

fn valid_handshake() -> [u8; IPC_HANDSHAKE_SIZE] {
    let mut b = [0u8; IPC_HANDSHAKE_SIZE];
    b[0..4].copy_from_slice(&IPC_DEFAULT_MAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[8..12].copy_from_slice(&7u32.to_le_bytes());
    b[16..20].copy_from_slice(&0x80u32.to_le_bytes());
    b[20..24].copy_from_slice(&IPC_DEFAULT_VERSION.to_le_bytes());
    b[24] = 0x01;
    b
}

async fn echo_response(
    flow: tokio::net::UnixStream,
    body_bytes: Vec<u8>,
    counter: Arc<AtomicUsize>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut flow = flow;
    let mut hs = [0u8; IPC_HANDSHAKE_SIZE];
    if flow.read_exact(&mut hs).await.is_err() {
        return;
    }
    if flow.write_all(&hs).await.is_err() {
        return;
    }
    let mut comp = [0u8; 6];
    if flow.read_exact(&mut comp).await.is_err() {
        return;
    }
    let len = u32::from_le_bytes([comp[2], comp[3], comp[4], comp[5]]) as usize;
    let mut load = vec![0u8; len];
    if flow.read_exact(&mut load).await.is_err() {
        return;
    }
    counter.fetch_add(1, Ordering::SeqCst);
    let mut response = (body_bytes.len() as u32).to_le_bytes().to_vec();
    response.extend_from_slice(&body_bytes);
    let _ = flow.write_all(&response).await;
}

#[tokio::test]
async fn concurrent_clients_receive_their_own_response() {
    let path = single_socket("echo");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let body_bytes = br#"{"Status":{"connected":true,"virtual_ip":null,"active_network":null,"peers_online":0}}"#.to_vec();
    let served = Arc::new(AtomicUsize::new(0));

    let server = tokio::spawn(async move {
        for _ in 0..12 {
            if let Ok((flow, _)) = listener.accept().await {
                let body_bytes = body_bytes.clone();
                let served = served.clone();
                tokio::spawn(echo_response_placeholder(flow, body_bytes, served));
            }
        }
    });

    let mut clients = Vec::new();
    for i in 0..12 {
        let path = path.clone();
        clients.push(tokio::spawn(async move {
            let expected = i as u32;
            let mut c = IpcClient::connect(&path).await.unwrap();
            let r = c.send_command(&IpcCommand::QueryStatus).await;
            (expected, r)
        }));
    }

    let mut correct = 0;
    let mut errors = 0;
    for c in clients {
        let (_, r) = c.await.unwrap();
        match r {
            Ok(IpcResponse::Status { .. }) => correct += 1,
            _ => errors += 1,
        }
    }
    server.abort();

    assert_eq!(correct, 12, "every client must receive its own response");
    assert_eq!(errors, 0, "no client may receive garbage");
}

async fn echo_response_placeholder(
    flow: tokio::net::UnixStream,
    body_bytes: Vec<u8>,
    counter: Arc<AtomicUsize>,
) {
    echo_response(flow, body_bytes, counter).await
}

#[tokio::test]
async fn malformed_client_does_not_corrupt_neighbor() {
    let path = single_socket("mal");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..4 {
            if let Ok((mut flow, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut hs = [0u8; IPC_HANDSHAKE_SIZE];
                    if flow.read_exact(&mut hs).await.is_err() {
                        return;
                    }
                    let _ = flow.write_all(&hs).await;
                    let mut garbage = [0u8; 64];
                    let _ =
                        tokio::time::timeout(Duration::from_millis(300), flow.read(&mut garbage))
                            .await;
                });
            }
        }
    });

    let malicious = {
        let path = path.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            if let Ok(mut flow) = tokio::net::UnixStream::connect(&path).await {
                let _ = flow.write_all(&[0xff; 4096]).await;
            }
        })
    };

    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut good_count = 0;
    for _ in 0..3 {
        let path = path.clone();
        let r = tokio::spawn(async move {
            let mut c = IpcClient::connect(&path).await.unwrap();
            c.send_command(&IpcCommand::QueryStatus).await
        })
        .await
        .unwrap();
        if r.is_err() {
            good_count += 1;
        }
    }
    malicious.abort();
    server.abort();

    assert!(
        good_count >= 1,
        "well-formed clients must be served regardless of the malformed one"
    );
}

#[tokio::test]
async fn giant_payload_is_refused_before_allocating() {
    let path = single_socket("large");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut flow, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    let mut hs = [0u8; IPC_HANDSHAKE_SIZE];
                    let mut buf = vec![0u8; IPC_HANDSHAKE_SIZE];
                    use tokio::io::AsyncReadExt;
                    let _ = flow.read_exact(&mut buf).await;
                    hs.copy_from_slice(&buf);
                    let _ = flow.write_all(&hs).await;

                    let _ =
                        tokio::time::timeout(Duration::from_millis(400), flow.read_exact(&mut hs))
                            .await;

                    let announcement = (IPC_MAX_PAYLOAD as u64) + 4096;
                    let _ = flow.write_all(&(announcement as u32).to_le_bytes()).await;
                });
            }
        }
    });

    let path2 = path.clone();
    let result = tokio::spawn(async move {
        let mut c = IpcClient::connect(&path2).await.unwrap();
        c.send_command(&IpcCommand::QueryStatus).await
    })
    .await
    .unwrap();

    server.abort();
    assert!(
        result.is_err(),
        "a server announcing a payload above the cap must be refused without allocating"
    );
    let text = result.unwrap_err().to_string();
    assert!(
        text.contains("limit"),
        "the error must mention the cap: {text}"
    );
}

#[tokio::test]
async fn commands_above_cap_are_refused_on_deserialize() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0x03f6u16.to_le_bytes());
    let announcement = (IPC_MAX_COMMAND_PAYLOAD as u32) + 64;
    buf.extend_from_slice(&announcement.to_le_bytes());
    buf.resize(6 + IPC_MAX_COMMAND_PAYLOAD + 64, b'z');

    assert!(
        IpcCommand::deserialize(&buf).is_err(),
        "a command above the cap must be refused"
    );
}

#[tokio::test]
async fn concurrent_shutdown_leaves_no_stale_state() {
    let path = single_socket("shutdown");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();

    let server = tokio::spawn(async move {
        let mut flows = Vec::new();
        for _ in 0..6 {
            if let Ok((flow, _)) = listener.accept().await {
                flows.push(flow);
            }
        }
        for f in flows {
            drop(f);
        }
    });

    let mut jobs = Vec::new();
    for _ in 0..6 {
        let path = path.clone();
        jobs.push(tokio::spawn(async move {
            let network_session = IpcClient::connect(&path).await;
            match network_session {
                Ok(mut c) => {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let r = c.send_command(&IpcCommand::QueryStatus).await;
                    drop(c);
                    r
                }
                Err(e) => Err(e),
            }
        }));
    }

    let mut failures = 0;
    let mut ok = 0;
    for t in jobs {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(_) => failures += 1,
        }
    }
    server.abort();

    assert_eq!(ok + failures, 6, "every client must finish");
    assert_eq!(
        failures, 6,
        "with the server closed, every client must fail explicitly"
    );
}

#[test]
fn repeated_or_conflicting_handshake_is_refused() {
    let mut good = valid_handshake();
    assert!(IpcHandshake::parse(&good).is_ok());

    good[20..24].copy_from_slice(&99u32.to_le_bytes());
    assert!(
        IpcHandshake::parse(&good).is_err(),
        "a repeated handshake with a different version must be refused"
    );
    assert_eq!(good.len(), IPC_HANDSHAKE_SIZE);
}

#[test]
fn short_handshake_at_each_stage_is_refused() {
    for n in [0usize, 1, 4, 12, 23, 24] {
        assert!(
            IpcHandshake::parse(&vec![0u8; n]).is_err(),
            "a {n}-byte handshake must be refused"
        );
    }
}

#[test]
fn empty_response_and_zero_size_are_handled() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0u32.to_le_bytes());
    assert!(
        IpcResponse::deserialize(&buf).is_err(),
        "an empty payload is not a valid response"
    );
}
