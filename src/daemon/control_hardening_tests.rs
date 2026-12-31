use super::*;
use crate::protocol::control::{
    NewConnection, RelayOffer, TAG_MEMBER_REMOVED, TAG_PRESENCE_CHANGE, TAG_REASON,
};

const NID_UNLISTED: [u8; 16] = [0xD7; 16];

fn encoded(op: ServerOp, body: impl FnOnce(&mut TlvEncoder)) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, op as u32).unwrap();
    body(&mut enc);
    enc.into_inner()
}

fn msg_member_removed(nid: [u8; 16], rid: u64) -> Vec<u8> {
    encoded(ServerOp::NetworksChanges, |enc| {
        enc.open(TAG_CHANGES).unwrap();
        enc.open(TAG_MEMBER_REMOVED).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.int64(TAG_RID, rid).unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
    })
}

fn msg_presence(rid: u64, presence: u32) -> Vec<u8> {
    encoded(ServerOp::NetworksChanges, |enc| {
        enc.open(TAG_CHANGES).unwrap();
        enc.open(TAG_PRESENCE_CHANGE).unwrap();
        enc.int64(TAG_RID, rid).unwrap();
        enc.int32(TAG_PRESENCE, presence).unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
    })
}

pub(super) fn msg_session_closed(reason: u32) -> Vec<u8> {
    encoded(ServerOp::SessionClosed, |enc| {
        enc.int32(TAG_REASON, reason).unwrap();
    })
}

fn msg_member_served_by(nid: [u8; 16], rid: u64, vip: [u8; 4], server: &str) -> Vec<u8> {
    encoded(ServerOp::NetworksChanges, |enc| {
        enc.open(TAG_CHANGES).unwrap();
        enc.open(TAG_MEMBER_UPSERT).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.int64(TAG_RID, rid).unwrap();
        enc.int32(TAG_VIP, u32::from_be_bytes(vip)).unwrap();
        enc.text(TAG_NODE_NAME, &format!("peer-{rid}")).unwrap();
        enc.text(TAG_SERVER_TEXT, server).unwrap();
        enc.int32(TAG_ROLE, 1).unwrap();
        enc.int32(TAG_PRESENCE, 1).unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
    })
}

fn msg_relay_offer(cid: u64, destination: std::net::SocketAddr) -> Vec<u8> {
    let mut msg = encoded(ServerOp::RelayOffer, |_| {});
    msg.extend(
        RelayOffer {
            cid,
            destination,
            ticket: vec![0x41; crate::protocol::control::RELAY_TICKET_LEN],
        }
        .as_bytes(),
    );
    msg
}

fn msg_offer(cid: u64, rid: u64) -> Vec<u8> {
    NewConnection {
        cid,
        rid,
        secret: secret_of(rid),
    }
    .as_bytes()
}

fn raw(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = (value.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(value);
    out
}

fn wire_name(units: &[u16]) -> Vec<u8> {
    units
        .iter()
        .chain(&[1u16])
        .flat_map(|unit| unit.to_be_bytes())
        .collect()
}

async fn wait_until(what: &str, limit: Duration, mut ready: impl AsyncFnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !ready().await {
        assert!(start.elapsed() < limit, "{what}: not within {limit:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    start.elapsed()
}

async fn power(ctx: &DaemonContext, enable: bool) -> IpcResponse {
    ctx.handle(IpcCommand::SwitchPower { enable }).await
}

fn silent_listener(address: &str) -> (std::net::TcpListener, std::net::SocketAddr) {
    let listener = std::net::TcpListener::bind(address).unwrap();
    let local = listener.local_addr().unwrap();
    (listener, local)
}

async fn start_stalled_dial(ctx: &Arc<DaemonContext>, b: &Broker, server: &str) {
    b.push_message(msg_member_served_by(NID_A, RID_PA, VIP_PA, server));
    wait_until("server of the peer", Duration::from_secs(5), async || {
        let roster = ctx.roster.lock().await;
        roster.get(&RID_PA).is_some_and(|p| p.server.is_some())
    })
    .await;
    let dialer = ctx.clone();
    tokio::spawn(async move {
        dialer
            .handle(IpcCommand::ConnectPeerViaBroker { rid: RID_PA })
            .await
    });
    wait_until("dial in progress", Duration::from_secs(2), async || {
        ctx.orchestrator.view(RID_PA).is_some()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn power_off_does_not_wait_for_a_stalled_join() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    b.with_state(|e| e.hold.insert(NETWORK_C.to_string()));
    let joiner = {
        let ctx = ctx.clone();
        tokio::spawn(async move { join(&ctx, NETWORK_C, PASSWORD_C).await })
    };
    wait_until("held join", Duration::from_secs(5), async || {
        b.with_state(|e| e.log.iter().any(|(_, t)| t == "join network-c"))
    })
    .await;
    let start = Instant::now();
    let off = {
        let ctx = ctx.clone();
        tokio::spawn(async move { power(&ctx, false).await })
    };
    wait_until("plane closed", Duration::from_secs(2), async || {
        plane.closing()
    })
    .await;
    assert!(is_success(&off.await.unwrap()));
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "power-off took {:?}",
        start.elapsed()
    );
    assert!(!is_success(&joiner.await.unwrap()));
    assert!(ctx.control_session_slot.lock().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_power_on_does_not_replace_the_plane() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&power(&ctx, false).await));
    let first = ctx.handle(IpcCommand::SwitchPower { enable: true });
    let second = ctx.handle(IpcCommand::SwitchPower { enable: true });
    assert!(is_success(&first.await));
    let plane = plane_of(&ctx).await;
    assert!(is_success(&second.await));
    assert!(Arc::ptr_eq(&plane, &plane_of(&ctx).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_relay_offer_does_not_delay_revocation() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    let (_relay, relay_address) = silent_listener("127.0.0.1:0");
    b.push_message(msg_offer(41_001, RID_PA));
    b.push_message(msg_relay_offer(41_001, relay_address));
    b.push_message(msg_member_removed(NID_B, RID_PB));
    wait_until("revocation", Duration::from_secs(4), async || {
        plane.view(RID_PB).is_none()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_behind_a_backlog_is_applied_promptly() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    for i in 0..200 {
        b.push_message(msg_presence(RID_PA, i % 2));
    }
    b.push_message(msg_member_removed(NID_B, RID_PB));
    let elapsed = wait_until("revocation", Duration::from_secs(4), async || {
        plane.view(RID_PB).is_none()
    })
    .await;
    println!("BACKLOG revoked_after={elapsed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn power_off_releases_the_plane_held_by_a_dial() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let (_server, _) = silent_listener("127.41.0.1:17301");
    start_stalled_dial(&ctx, &b, "127.41.0.1").await;
    let plane = Arc::downgrade(&plane_of(&ctx).await);
    assert!(is_success(&power(&ctx, false).await));
    assert!(
        plane.upgrade().is_none(),
        "a dial still holds the closed plane and its TAP"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_peer_link_cancels_the_dial() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let (_server, _) = silent_listener("127.41.0.2:17301");
    start_stalled_dial(&ctx, &b, "127.41.0.2").await;
    let closed = ctx.handle(IpcCommand::ClosePeerLink { rid: RID_PA }).await;
    assert!(is_success(&closed), "{closed:?}");
    assert!(ctx.orchestrator.view(RID_PA).is_none());
    assert_eq!(ctx.pending_reconnects().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newer_offer_replaces_the_pending_one() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    b.push_message(msg_offer(41_101, RID_PA));
    b.push_message(msg_offer(41_102, RID_PA));
    wait_until("newer offer", Duration::from_secs(4), async || {
        let expected = ctx.expected_links.lock().await;
        let acceptances = ctx.inbound_accepts.lock().await;
        expected.get(&RID_PA).is_some_and(|m| m.cid == 41_102)
            && acceptances.keys().copied().collect::<Vec<_>>() == [41_102]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_removal_revokes_the_network() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    let mut shared = open_channel(&plane, RID_PS, VIP_PS).await.unwrap();
    b.push_message(msg_member_removed(NID_A, OWN_RID));
    wait_networks(&ctx, &[NETWORK_B]).await;
    wait_until("link of A closed", Duration::from_secs(2), async || {
        plane.view(RID_PA).is_none()
    })
    .await;
    assert!(plane.admission_revision(RID_PA).is_err());
    assert_eq!(*ctx.joined_networks.lock().await, [NETWORK_B.to_string()]);
    assert!(!ctx.network_passwords.lock().await.contains_key(NETWORK_A));
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    round_trip(&plane, &mut shared, node_of(VIP_PS), 0x4100_0001).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_own_removal_does_not_undo_a_rejoin() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    stop_pump(&ctx).await;
    assert!(is_success(&leave_network(&ctx, NETWORK_A).await));
    b.push_message(msg_member_removed(NID_A, OWN_RID));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    resume_pump(&ctx).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_peer_name_keeps_the_session_and_the_removals() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    let session = b.session();
    let mut upsert = raw(TAG_NID.0, &NID_A);
    upsert.extend(raw(TAG_RID.0, &3_700_099u64.to_be_bytes()));
    upsert.extend(raw(TAG_VIP.0, &[26, 37, 0, 99]));
    upsert.extend(raw(TAG_ROLE.0, &1u32.to_be_bytes()));
    upsert.extend(raw(
        TAG_NODE_NAME.0,
        &wire_name(&[0x50, 0x07, 0xD800, 0x51]),
    ));
    let mut removal = raw(TAG_NID.0, &NID_B);
    removal.extend(raw(TAG_RID.0, &RID_PB.to_be_bytes()));
    let mut changes = raw(TAG_MEMBER_UPSERT.0, &upsert);
    changes.extend(raw(TAG_MEMBER_REMOVED.0, &removal));
    let mut msg = encoded(ServerOp::NetworksChanges, |_| {});
    msg.extend(raw(TAG_CHANGES.0, &changes));
    b.push_message(msg);
    wait_until("removal applied", Duration::from_secs(4), async || {
        plane.view(RID_PB).is_none() && plane.admission_revision(RID_PB).is_err()
    })
    .await;
    wait_member(&ctx, 3_700_099, &[NID_A]).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(b.session(), session, "the control session was dropped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_snapshot_is_accepted() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let session = b.session();
    let mut snapshot = raw(TAG_VIP.0, &OWN_VIP);
    snapshot.extend(raw(TAG_COMPANION.0, &[0x5c; 16]));
    for (name, nid) in [(NETWORK_A, NID_A), (NETWORK_B, NID_B)] {
        let mut network = raw(TAG_NID.0, &nid);
        let units: Vec<u16> = name.encode_utf16().collect();
        network.extend(raw(TAG_NETWORK_NAME.0, &wire_name(&units)));
        snapshot.extend(raw(TAG_NETWORK_CONTAINER.0, &network));
    }
    let count = 1500u32;
    for i in 0..count {
        let rid = 3_800_000 + u64::from(i);
        let vip = (u32::from_be_bytes([26, 38, 0, 1]) + i).to_be_bytes();
        let mut peer = raw(TAG_RID.0, &rid.to_be_bytes());
        peer.extend(raw(TAG_VIP.0, &vip));
        let units: Vec<u16> = format!("peer-{rid}").encode_utf16().collect();
        peer.extend(raw(TAG_NODE_NAME.0, &wire_name(&units)));
        snapshot.extend(raw(TAG_PEER_ENTRY.0, &peer));
        let mut membership = raw(TAG_NID.0, &NID_A);
        membership.extend(raw(TAG_RID.0, &rid.to_be_bytes()));
        membership.extend(raw(TAG_ROLE.0, &1u32.to_be_bytes()));
        snapshot.extend(raw(TAG_MEMBERSHIP.0, &membership));
    }
    let mut msg = encoded(ServerOp::Networks, |_| {});
    msg.extend(raw(TAG_SNAPSHOT_CONTAINER.0, &snapshot));
    assert!(msg.len() > 65_536, "{}", msg.len());
    b.push_message(msg);
    wait_member(&ctx, 3_800_000 + u64::from(count) - 1, &[NID_A]).await;
    assert_eq!(b.session(), session);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_while_powered_off_does_not_attach() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&power(&ctx, false).await));
    let sessions = b.session();
    assert!(!is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    assert!(!is_success(&create(&ctx, "network-new", "password").await));
    assert!(ctx.control_session_slot.lock().await.is_none());
    assert_eq!(b.session(), sessions, "the daemon attached while off");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dead_session_without_membership_is_replaced() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    b.with_state(|e| e.refuse.insert(NETWORK_C.to_string()));
    assert!(!is_success(&join(&ctx, NETWORK_C, PASSWORD_C).await));
    b.with_state(|e| e.session += 1);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let joined = join(&ctx, NETWORK_A, PASSWORD_A).await;
    assert!(is_success(&joined), "{joined:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_identity_stops_reconnecting_until_power_cycle() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let sessions = b.session();
    b.push_message(msg_session_closed(1));
    wait_until("replacement noticed", Duration::from_secs(3), async || {
        ctx.session_replaced.load(Ordering::SeqCst)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(b.session(), sessions, "the daemon fought for the identity");
    assert!(is_success(&power(&ctx, false).await));
    assert!(is_success(&power(&ctx, true).await));
    join_a_and_b(&ctx).await;
    b.push_message(msg_member_removed(NID_A, RID_PA));
    wait_until(
        "revocation after the cycle",
        Duration::from_secs(4),
        async || member_networks(&ctx, RID_PA).await.is_none(),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn power_off_clears_roster_and_peer_manager() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    assert!(!ctx.roster.lock().await.is_empty());
    assert!(is_success(&power(&ctx, false).await));
    assert!(ctx.roster.lock().await.is_empty());
    assert!(ctx.peer_manager.lock().await.list_peers().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_link_is_refused_by_default() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    let own_rid = *ctx.own_rid.lock().await;
    let response = ctx
        .handle(IpcCommand::OpenPeerLink {
            addr: "127.0.0.1:0".to_string(),
            rid: 3_700_777,
            own_rid: 3_700_778,
            vip: [26, 37, 0, 77],
            secret: b"secret-manual".to_vec(),
            listen: true,
        })
        .await;
    assert!(
        matches!(response, IpcResponse::Error { code: 403, .. }),
        "{response:?}"
    );
    assert_eq!(*ctx.own_rid.lock().await, own_rid);
    assert_eq!(ctx.pending_offers().await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_management_is_not_reported_as_success() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    b.with_state(|e| {
        e.refuse_leave = true;
        e.refuse_management = Some(20);
    });
    let response = ctx
        .handle(IpcCommand::ManageNetworkKick {
            nid: u128::from_le_bytes(NID_A),
            target_rid: RID_PA,
        })
        .await;
    assert!(
        matches!(
            response,
            IpcResponse::NetworkActionResult { success: false, .. }
        ),
        "{response:?}"
    );
    let legacy = ctx
        .handle(IpcCommand::ManageNetwork {
            action: ipc::NetworkAction::Leave,
            network_id: network_id_from_name(NETWORK_A) as u128,
            target_rid: None,
            password: None,
        })
        .await;
    assert!(
        matches!(
            legacy,
            IpcResponse::NetworkActionResult { success: false, .. }
        ),
        "{legacy:?}"
    );
    assert_eq!(broker_networks(&ctx).await, [NETWORK_A, NETWORK_B]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_search_keeps_the_session_and_the_messages_that_come_before_its_answer() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let session = b.session();
    let search = async |query: &str| {
        ctx.handle(IpcCommand::SearchNetworks {
            query: query.to_string(),
            cursor: 0,
        })
        .await
    };
    let IpcResponse::NetworkSearchResults { networks, .. } = search(" game ").await else {
        panic!("no result");
    };
    let found: Vec<_> = networks
        .iter()
        .map(|n| (n.name.as_str(), n.member_count))
        .collect();
    assert_eq!(found, [("found for game", 42)]);
    // The server sent the removal of a member just before the answer.
    wait_until("the removal", Duration::from_secs(4), async || {
        member_networks(&ctx, RID_PB)
            .await
            .is_none_or(|(_, n)| n.is_empty())
    })
    .await;
    assert!(matches!(
        search(&"x".repeat(65)).await,
        IpcResponse::Error { code: 400, .. }
    ));
    assert_eq!(b.session(), session);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_with_an_unusable_vip_is_not_reachable() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let marker = 3_700_055;
    for (rid, vip) in [
        (3_700_051, [192, 168, 1, 10]),
        (3_700_052, OWN_VIP),
        (3_700_053, [26, 0, 0, 0]),
        (3_700_054, [26, 255, 255, 255]),
        (marker, [26, 37, 0, 55]),
    ] {
        b.push_message(msg_member_upsert(NID_A, rid, vip));
    }
    wait_member(&ctx, marker, &[NID_A]).await;
    let roster = ctx.roster.lock().await;
    assert!(roster.get(&marker).is_some_and(|p| p.vip.is_some()));
    for rid in 3_700_051..marker {
        assert!(
            roster.get(&rid).is_none_or(|p| p.vip.is_none()),
            "rid {rid} kept an unusable VIP"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changed_vip_closes_the_old_link() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _remote = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    b.push_message(msg_member_upsert(NID_A, RID_PA, [26, 37, 0, 61]));
    wait_until("old link closed", Duration::from_secs(4), async || {
        plane.view(RID_PA).is_none()
    })
    .await;
    assert!(plane.admission_revision(RID_PA).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejoin_revokes_a_member_of_an_unlisted_network() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let rid = 3_700_071;
    plane.restore_admission(rid);
    let _remote = open_channel(&plane, rid, [26, 37, 0, 71]).await.unwrap();
    drop_control(&ctx).await;
    ctx.presence.lock().await.members.insert(
        rid,
        MemberEvidence {
            generation: 0,
            networks: BTreeSet::from([NID_UNLISTED]),
            presence: None,
        },
    );
    install_session_simulating_reconnect(&ctx, &b).await;
    ctx.rejoin_networks().await;
    resume_pump(&ctx).await;
    wait_until(
        "unconfirmed member revoked",
        Duration::from_secs(4),
        async || plane.view(rid).is_none(),
    )
    .await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_during_an_outage_reconciles_lost_networks() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    let mut shared = open_channel(&plane, RID_PS, VIP_PS).await.unwrap();
    drop_control(&ctx).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.refuse.insert(NETWORK_A.to_string());
    });
    assert!(is_success(&join(&ctx, NETWORK_C, PASSWORD_C).await));
    resume_pump(&ctx).await;
    wait_until(
        "lost network reconciled",
        Duration::from_secs(4),
        async || plane.view(RID_PA).is_none(),
    )
    .await;
    wait_networks(&ctx, &[NETWORK_B, NETWORK_C]).await;
    round_trip(&plane, &mut shared, node_of(VIP_PS), 0x4100_0002).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_names_with_control_characters_are_refused() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    for name in [
        "network\nfalse",
        "network\u{1b}[31m",
        "x".repeat(65).as_str(),
    ] {
        for response in [
            join(&ctx, name, "password").await,
            create(&ctx, name, "password").await,
        ] {
            assert!(
                matches!(response, IpcResponse::Error { code: 400, .. }),
                "{response:?}"
            );
        }
    }
    assert_eq!(b.session(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manually_added_peers_are_bounded() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    let mut refused = 0;
    for rid in 1..=5_000 {
        let response = ctx.handle(IpcCommand::AddPeer { rid, nid: NID_A }).await;
        refused += usize::from(!is_success(&response));
    }
    assert!(refused > 0, "AddPeer has no limit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_broker_becomes_a_control_loss() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let sessions = b.session();
    b.with_state(|e| e.mute = true);
    let mut missed = 0;
    for _ in 0..3 {
        assert_eq!(b.session(), sessions, "lost after {missed} misses");
        ctx.control_step(true, &mut missed).await;
    }
    assert!(
        b.session() > sessions,
        "an unanswered session still counts as active"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_plane_powers_the_daemon_off() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    plane_of(&ctx).await.close();
    wait_until("power off", Duration::from_secs(8), async || {
        !ctx.connected.load(Ordering::SeqCst) && ctx.plane.lock().await.is_none()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_purpose_5_session_still_delivers_the_offer() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let rsa = test_rsa();
    let modulus = rsa.n().to_vec();
    let pause = Duration::from_millis(400);
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        std::thread::sleep(pause);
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
        std::thread::sleep(pause);
        session.send(&msg_login_complete()).unwrap();
        std::thread::sleep(pause);
        session.send(&msg_offer(77, RID_PA)).unwrap();
        session
    });
    let target = crate::orchestration::DialTarget {
        rid: RID_PA,
        vip: VIP_PA,
        server: [127, 0, 0, 1],
        port,
        own_rid: 4001,
        name: "test-node".into(),
        credential: CREDENTIAL.to_vec(),
        server_key_modulus: modulus,
        relay_only: false,
        prefer_direct: false,
        is_acceptor: false,
    };
    let opened = tokio::task::spawn_blocking(move || {
        crate::orchestration::open_broker_session(
            &target,
            &crate::orchestration::RaceTimings::for_tests(),
        )
    })
    .await
    .unwrap();
    assert_eq!(opened.map(|(offer, _, _)| offer.cid).unwrap(), 77);
    drop(server.join().unwrap());
}

#[path = "control_outage_tests.rs"]
mod control_outage_tests;

#[path = "control_recovery_tests.rs"]
mod control_recovery_tests;

#[path = "automatic_tests.rs"]
mod automatic_tests;

#[path = "device_name_tests.rs"]
mod device_name_tests;

#[path = "network_admin_tests.rs"]
pub(super) mod network_admin_tests;

#[path = "chat_tests.rs"]
pub(super) mod chat_tests;
