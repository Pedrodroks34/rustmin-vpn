use rustmin_vpn::daemon::ipc::{IpcCommand, IpcResponse, Membership};

#[test]
fn leave_network_carries_requested_id() {
    let cmd = IpcCommand::LeaveNetwork {
        network_id: 0x1234_5678,
    };
    let bytes = cmd.serialize().unwrap();
    let back = IpcCommand::deserialize(&bytes).unwrap();
    assert_eq!(back, cmd, "the network_id must survive the roundtrip");
}

#[test]
fn leave_network_never_generates_uuid_when_both_blank() {
    let source = std::fs::read_to_string("src/daemon/mod.rs").unwrap();
    let region = source
        .split("IpcCommand::LeaveNetwork { network_id } =>")
        .nth(1)
        .expect("the LeaveNetwork handler must exist");
    let block = region.split("IpcCommand::EnumNetworks =>").next().unwrap();

    let occurrences = block.matches("uuid::Uuid::new_v4()").count();
    assert_eq!(
        occurrences, 0,
        "the LeaveNetwork handler must not generate a random UUID; found {occurrences}"
    );
    assert!(
        block.contains("network_id_from_name"),
        "the handler must derive the id from the active network name"
    );
    assert!(
        block.contains("let Some(nid) = nid else")
            && block.contains("The NID of the network is not available"),
        "an unknown id must be refused explicitly"
    );
}

/// A daemon in two networks. The name of the second one looks like a number.
struct TwoNetworks {
    asked: std::sync::Mutex<Vec<IpcCommand>>,
    online: std::sync::atomic::AtomicBool,
}

impl rustmin_vpn::daemon::ipc::IpcHandler for TwoNetworks {
    fn handle(
        &self,
        command: IpcCommand,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + '_>> {
        // An older daemon does not send the newer fields.
        let network = |name: &str, nid: &str, id: u64| -> Membership {
            serde_json::from_value(serde_json::json!({
                "name": name, "nid": nid, "id": id, "peers": [],
            }))
            .unwrap()
        };
        Box::pin(async move {
            let online = self.online.load(std::sync::atomic::Ordering::SeqCst);
            if matches!(command, IpcCommand::PresenceSnapshot) {
                let memberships = match online {
                    true => vec![network("my-network", "0a", 5), network("1234", "0b", 6)],
                    false => Vec::new(),
                };
                return IpcResponse::PresenceSnapshot {
                    powered: true,
                    control_session: online.then(|| "SessionActive".to_string()),
                    active_network: None,
                    active_network_id: None,
                    network_ids: Default::default(),
                    memberships,
                    networks: Vec::new(),
                    peers: vec![serde_json::from_value(serde_json::json!({
                        "rid": 7, "name": "node-b", "vip": "26.0.0.7", "listed": true,
                        "presence": "online", "channel": "authenticated", "route": "ENET",
                        "traffic": null, "last_error": null, "rtt_us": 31_000,
                    }))
                    .unwrap()],
                    virtual_ip: None,
                    virtual_mac: None,
                    plane: None,
                    own_rid: None,
                    own_name: None,
                    broker_rtt_us: None,
                    vpn: Default::default(),
                    chats: Vec::new(),
                    firewall: None,
                };
            }
            self.asked.lock().unwrap().push(command);
            IpcResponse::Success {
                message: "ok".to_string(),
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_line_finds_networks_and_peers_by_name() {
    use rustmin_vpn::daemon::ipc::IpcServer;
    use std::os::unix::fs::DirBuilderExt;
    let directory = std::env::temp_dir().join(format!("rustmin-leave-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let path = directory.join("daemon.sock");
    let mut server = IpcServer::new(&path);
    server.bind().unwrap();
    let handler = std::sync::Arc::new(TwoNetworks {
        asked: Default::default(),
        online: true.into(),
    });
    let (stop, stopped) = tokio::sync::broadcast::channel(1);
    let serving = tokio::spawn(server.run_loop(handler.clone(), stopped));
    let run = |args: Vec<&'static str>| {
        let (home, path) = (directory.clone(), path.clone());
        async move {
            let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rustmin"))
                .args(args)
                .env("RUSTMIN_SOCKET", path)
                .env("HOME", home)
                .output()
                .await
                .unwrap();
            [output.stdout, output.stderr].map(|text| String::from_utf8_lossy(&text).into_owned())
        }
    };
    let leave = |network: &'static str| {
        let answer = run(vec!["leave", "--network", network]);
        async move {
            let [_, error] = answer.await;
            error
        }
    };
    let by_nid = |nid: &str| IpcCommand::LeaveNetworkByNid {
        nid: nid.to_string(),
    };
    for (network, expected) in [
        ("my-network", by_nid("0a")),
        ("1234", by_nid("0b")),
        ("77", IpcCommand::LeaveNetwork { network_id: 77 }),
    ] {
        leave(network).await;
        let asked = std::mem::take(&mut *handler.asked.lock().unwrap());
        assert_eq!(format!("{asked:?}"), format!("{:?}", [expected]));
    }
    let [shown, _] = run(vec!["peer", "transport", "node-b", "tcp"]).await;
    let asked = std::mem::take(&mut *handler.asked.lock().unwrap());
    assert!(
        matches!(asked[..], [IpcCommand::SetPeerTransport { rid: 7, .. }]),
        "{asked:?}"
    );
    assert!(shown.contains("peer 7: tcp. The current connection stays until"));
    assert!(
        shown.contains("connected · ENET (direct UDP) · 31.0 ms"),
        "{shown}"
    );
    let error = leave("other-network").await;
    assert!(error.contains("rustmin list"), "{error}");
    handler
        .online
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let error = leave("my-network").await;
    assert!(error.contains("rustmin status"), "{error}");
    assert!(handler.asked.lock().unwrap().is_empty(), "nothing is asked");
    let _ = stop.send(());
    serving.await.unwrap().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
}
