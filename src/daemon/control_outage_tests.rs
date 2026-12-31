use super::*;

async fn control_ended(ctx: &Arc<DaemonContext>) {
    wait_until("control loss", Duration::from_secs(4), async || {
        !ctx.control_was_active() && !ctx.presence.lock().await.networks_at_loss.is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_join_in_an_outage_still_reconciles() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.refuse.insert(NETWORK_A.to_string());
        e.refuse.insert(NETWORK_C.to_string());
        e.session += 1;
    });
    control_ended(&ctx).await;
    assert!(!is_success(&join(&ctx, NETWORK_C, PASSWORD_C).await));
    tokio::time::sleep(Duration::from_secs(8)).await;
    let linked = plane.view(RID_PA).is_some_and(|v| !v.dead);
    let before = b.session();
    b.with_state(|e| e.session += 1);
    tokio::time::sleep(Duration::from_secs(8)).await;
    let reconnected = b.session() > before + 1;
    assert!(!linked, "a peer of a lost network kept its link");
    assert!(reconnected, "the daemon stopped reconnecting");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_replaced_by_a_join_records_the_loss() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    stop_pump(&ctx).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.refuse.insert(NETWORK_A.to_string());
        e.session += 1;
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let first = join(&ctx, NETWORK_C, PASSWORD_C).await;
    assert!(!is_success(&first), "{first:?}");
    assert!(ctx.control_session_slot.lock().await.is_none());
    let second = join(&ctx, NETWORK_C, PASSWORD_C).await;
    assert!(is_success(&second), "{second:?}");
    resume_pump(&ctx).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let linked = plane.view(RID_PA).is_some_and(|v| !v.dead);
    assert!(!linked, "a peer of a lost network kept its link");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_removal_before_the_local_record_is_kept() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_B, PASSWORD_B).await));
    let epoch = ctx.power_epoch.load(Ordering::SeqCst);
    let (_, recorded) = ctx
        .join_over_session(
            epoch,
            NETWORK_A,
            JoinAccess::Password(PASSWORD_A),
            JoinOrigin::User,
        )
        .await
        .unwrap();
    b.push_message(msg_member_removed(NID_A, OWN_RID));
    wait_until("removal applied", Duration::from_secs(4), async || {
        ctx.presence.lock().await.left_networks.contains(&NID_A)
    })
    .await;
    let networks = broker_networks(&ctx).await;
    assert!(recorded);
    assert_eq!(networks, [NETWORK_B], "the removal was undone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_read_by_a_failed_request_is_applied() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    stop_pump(&ctx).await;
    b.push_message(msg_member_removed(NID_B, RID_PB));
    tokio::time::sleep(Duration::from_millis(300)).await;
    b.close.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let kicked = ctx
        .handle(IpcCommand::ManageNetworkKick {
            nid: u128::from_le_bytes(NID_A),
            target_rid: RID_PA2,
        })
        .await;
    assert!(!is_success(&kicked), "{kicked:?}");
    resume_pump(&ctx).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let linked = plane.view(RID_PB).is_some_and(|v| !v.dead);
    assert!(!linked, "a removal that was read was dropped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_answer_after_power_off_leaves_nothing() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let hold = ctx.self_ref.lock().await;
    let joiner = {
        let ctx = ctx.clone();
        tokio::spawn(async move { join(&ctx, NETWORK_C, PASSWORD_C).await })
    };
    wait_until("join confirmed", Duration::from_secs(5), async || {
        b.with_state(|e| e.log.iter().any(|(_, t)| t == "joined network-c"))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let off = {
        let ctx = ctx.clone();
        tokio::spawn(async move { power(&ctx, false).await })
    };
    tokio::time::sleep(Duration::from_millis(1000)).await;
    drop(hold);
    assert!(is_success(&off.await.unwrap()));
    assert!(!is_success(&joiner.await.unwrap()));
    let roster = ctx.roster.lock().await.len();
    let networks = broker_networks(&ctx).await;
    let peers = ctx.peer_manager.lock().await.list_peers().len();
    assert!(roster == 0 && networks.is_empty() && peers == 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_join_after_a_replacement_restores_supervision() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    b.push_message(msg_session_closed(1));
    wait_until("replacement noticed", Duration::from_secs(3), async || {
        ctx.session_replaced.load(Ordering::SeqCst)
    })
    .await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    let before = b.session();
    b.with_state(|e| e.session += 1);
    tokio::time::sleep(Duration::from_secs(8)).await;
    let after = b.session();
    assert!(after > before + 1, "an ordinary loss is not recovered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_in_an_outage_keeps_the_networks_that_the_server_lists() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    b.with_state(|e| e.session += 1);
    control_ended(&ctx).await;
    assert!(is_success(&join(&ctx, NETWORK_C, PASSWORD_C).await));
    tokio::time::sleep(Duration::from_secs(4)).await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B, NETWORK_C]).await;
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    let evidence = ctx.presence.lock().await;
    let member = evidence.members.get(&RID_PS).expect("member of both");
    assert_eq!(
        member.generation, generation,
        "confirmed by the new session"
    );
    // The server still has these memberships: joining again would send the passwords for nothing.
    let events = b.session_events(b.session());
    for name in [NETWORK_A, NETWORK_B] {
        assert!(!events.iter().any(|e| *e == format!("joined {name}")));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_closes_the_plane_during_a_join() {
    let b = default_broker();
    let path = std::env::temp_dir().join(format!("rustmin-stop-{}.sock", std::process::id()));
    let mut cfg = crate::config::Config::default();
    cfg.interface.mock_mode = true;
    let mut daemon = Daemon::new(cfg).with_ipc_socket(path.clone());
    let ctx = daemon.context();
    *ctx.forced_identity.lock().await = Some(DeviceIdentity {
        rid: OWN_RID,
        vip: OWN_VIP,
        server: b.address,
        name: "node".to_string(),
        companion: [1u8; 16],
        credential: CREDENTIAL.to_vec(),
        legacy_credential: None,
    });
    *ctx.control_key_modulus.lock().await = Some(b.modulus.clone());
    daemon.start().await.unwrap();
    assert!(is_success(&power(&ctx, true).await));
    let plane = plane_of(&ctx).await;
    b.with_state(|e| e.hold.insert(NETWORK_C.to_string()));
    let client_path = path.clone();
    tokio::spawn(async move {
        let mut client = ipc::IpcClient::connect(&client_path).await.unwrap();
        let _ = client
            .send_command(&IpcCommand::JoinNetwork {
                network_name: NETWORK_C.to_string(),
                password: PASSWORD_C.to_string(),
            })
            .await;
    });
    wait_until("held join", Duration::from_secs(5), async || {
        b.with_state(|e| e.log.iter().any(|(_, t)| t == "join network-c"))
    })
    .await;
    let start = Instant::now();
    let stop = tokio::spawn(async move { daemon.stop().await });
    let mut closed_after = None;
    while start.elapsed() < Duration::from_secs(45) && closed_after.is_none() {
        if plane.closing() {
            closed_after = Some(start.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = stop.await;
    assert!(closed_after.is_some_and(|t| t < Duration::from_secs(5)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dripped_record_becomes_a_control_loss() {
    let rsa = test_rsa();
    let modulus = rsa.n().to_vec();
    let (listener, address) = loop {
        let address = next_address();
        if let Ok(l) = std::net::TcpListener::bind((Ipv4Addr::from(address), PORT)) {
            break (l, address);
        }
    };
    let close = Arc::new(AtomicBool::new(false));
    let wire = {
        let close = close.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut drip = stream.try_clone().unwrap();
            let auth = Authenticator {
                secret_bytes: Box::new(|_, _| Some(ShCredential::Password(CREDENTIAL.to_vec()))),
            };
            let mut session: SecureSession<TcpStream, TcpStream> = accept_server(
                stream.try_clone().unwrap(),
                stream,
                vec![0u8; 65536],
                vec![0u8; 65536],
                &PrivateKey::from_rsa(rsa),
                &auth,
                &[3u8; 16],
                &[5u8; 64],
            )
            .unwrap()
            .session;
            session.receive().unwrap();
            session.send(&msg_login_complete()).unwrap();
            session
                .send(&msg_snapshot(
                    &BrokerState::default(),
                    &[(NETWORK_A, NID_A)],
                ))
                .unwrap();
            std::thread::sleep(Duration::from_millis(1200));
            use std::io::Write;
            let mut bytes = vec![0u8, 0, 0x10, 0];
            bytes.extend([0u8; 16]);
            for byte in bytes {
                if close.load(Ordering::SeqCst) || drip.write_all(&[byte]).is_err() {
                    return;
                }
                for _ in 0..50 {
                    if close.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        })
    };
    let b = Broker {
        state: Default::default(),
        close,
        address,
        modulus,
        wire: Some(wire),
    };
    let (ctx, _guard) = daemon_no_broker(&b).await;
    {
        let epoch = ctx.power_epoch.load(Ordering::SeqCst);
        let identity = ctx.forced_identity.lock().await.clone().unwrap();
        let mut slot = ctx.control_session_slot.lock().await;
        ctx.attach_control(&mut slot, identity, epoch)
            .await
            .unwrap();
        ctx.activate_control().await;
    }
    let start = Instant::now();
    let mut slot_free_after = None;
    tokio::time::sleep(Duration::from_secs(2)).await;
    while start.elapsed() < Duration::from_secs(60) {
        if let Ok(slot) =
            tokio::time::timeout(Duration::from_millis(900), ctx.control_session_slot.lock()).await
        {
            if start.elapsed() > Duration::from_secs(8) || slot.is_none() {
                slot_free_after = Some(start.elapsed());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        slot_free_after.is_some(),
        "one record holds the control session"
    );
}

fn msg_kick_done(id: u64, nid: [u8; 16], rid: u64) -> Vec<u8> {
    encoded(ServerOp::NetworkResponse, |enc| {
        enc.open(TAG_NETWORK_RESPONSE_CONTAINER).unwrap();
        enc.int32(TAG_NETWORK_ACTION, 4).unwrap();
        enc.int64(TAG_REQUEST_ID, id).unwrap();
        enc.int32(TAG_CONTEXT, id as u32).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.int64(TAG_RID, rid).unwrap();
        enc.close().unwrap();
    })
}

async fn kick_pa(ctx: &Arc<DaemonContext>, b: &Broker) -> IpcResponse {
    let id = ctx.request_counter.load(Ordering::Relaxed).wrapping_add(1);
    b.push_message(msg_kick_done(id, NID_A, RID_PA));
    tokio::time::sleep(Duration::from_millis(300)).await;
    ctx.handle(IpcCommand::ManageNetworkKick {
        nid: u128::from_le_bytes(NID_A),
        target_rid: RID_PA,
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confirmed_kick_revokes_the_peer() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    stop_pump(&ctx).await;
    let kicked = kick_pa(&ctx, &b).await;
    assert!(
        matches!(
            kicked,
            IpcResponse::NetworkActionResult { success: true, .. }
        ),
        "{kicked:?}"
    );
    assert!(plane.view(RID_PA).is_none());
    assert!(plane.admission_revision(RID_PA).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upsert_older_than_a_kick_does_not_readmit() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    stop_pump(&ctx).await;
    b.push_message(msg_member_upsert(NID_A, RID_PA, VIP_PA));
    let kicked = kick_pa(&ctx, &b).await;
    assert!(
        matches!(
            kicked,
            IpcResponse::NetworkActionResult { success: true, .. }
        ),
        "{kicked:?}"
    );
    assert!(plane.admission_revision(RID_PA).is_err());
    resume_pump(&ctx).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let member = member_networks(&ctx, RID_PA).await;
    let admitted = plane.admission_revision(RID_PA).is_ok();
    assert!(member.is_none() && !admitted, "the kicked peer is back");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_acceptances_of_one_peer_are_bounded() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let (relay, relay_address) = silent_listener("127.0.0.1:0");
    let server = std::thread::spawn(move || {
        use std::io::Write;
        let mut kept = Vec::new();
        let body = crate::relay::tcp::PairingResponse {
            kind: crate::relay::tcp::PAIRED_RESPONSE_KIND,
        }
        .to_bytes();
        for _ in 0..12 {
            let (mut stream, _) = relay.accept().unwrap();
            stream
                .write_all(&(body.len() as u32).to_be_bytes())
                .and_then(|()| stream.write_all(&body))
                .unwrap();
            kept.push(stream);
        }
        std::thread::sleep(Duration::from_secs(3));
    });
    let mut most = 0;
    for i in 0..12u64 {
        b.push_message(msg_offer(43_000 + i, RID_PA));
        b.push_message(msg_relay_offer(43_000 + i, relay_address));
        wait_until("offer consumed", Duration::from_secs(4), async || {
            ctx.relay_accepts.lock().await.contains_key(&(43_000 + i))
                && !ctx.expected_links.lock().await.contains_key(&RID_PA)
        })
        .await;
        most = most.max(ctx.relay_accepts.lock().await.len());
    }
    assert!(most <= 1, "{most} concurrent acceptances for one peer");
    server.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_removal_is_not_skipped() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    let session = b.session();
    b.with_state(|e| e.links.retain(|(rid, _, _)| *rid != RID_PB));
    let changes = raw(TAG_MEMBER_REMOVED.0, &raw(TAG_NID.0, &NID_B[..15]));
    let mut msg = encoded(ServerOp::NetworksChanges, |_| {});
    msg.extend(raw(TAG_CHANGES.0, &changes));
    b.push_message(msg);
    wait_until(
        "revoked after reload",
        Duration::from_secs(10),
        async || plane.view(RID_PB).is_none(),
    )
    .await;
    assert!(b.session() > session);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn negotiation_for_a_moved_vip_does_not_register() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let local_node = plane.local_node();
    let own_rid = plane.current_own_rid();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let remote = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let _ = release_rx.await;
        let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
        PeerLink::accept(
            r,
            w,
            PeerLinkParams {
                own_rid: RID_PA,
                peer_rid: own_rid,
                own_vip: VIP_PA,
                peer_vip: local_node.vip,
                secret: secret_of(RID_PA),
            },
        )
        .await
    });
    let opener = {
        let plane = plane.clone();
        tokio::spawn(async move {
            let s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
            plane
                .open_link(r, w, RID_PA, VIP_PA, secret_of(RID_PA))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    b.push_message(msg_member_upsert(NID_A, RID_PA, [26, 37, 0, 61]));
    b.push_message(msg_member_upsert(NID_A, RID_PA2, VIP_PA));
    wait_until("vip moved", Duration::from_secs(4), async || {
        ctx.roster.lock().await.get(&RID_PA2).and_then(|p| p.vip) == Some(VIP_PA)
    })
    .await;
    release_tx.send(()).unwrap();
    let opened = opener.await.unwrap();
    let _keep = remote.await;
    assert!(
        opened.is_err(),
        "a link was registered for the previous VIP"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unusable_new_vip_closes_the_old_link() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    b.push_message(msg_member_upsert(NID_A, RID_PA, [192, 168, 1, 10]));
    wait_until("vip dropped", Duration::from_secs(4), async || {
        ctx.roster
            .lock()
            .await
            .get(&RID_PA)
            .is_some_and(|p| p.vip.is_none())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let linked = plane.view(RID_PA).is_some_and(|v| !v.dead);
    assert!(!linked, "the link of the previous VIP is still open");
}
