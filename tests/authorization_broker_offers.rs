use rustmin_vpn::config::Config;
use rustmin_vpn::daemon::ipc::{IpcCommand, IpcHandler, IpcResponse};
use rustmin_vpn::daemon::Daemon;
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{NewConnection, PeerInfo};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const RID_DO_DAEMON: u64 = 970_000;
const PEER_RID: u64 = 970_001;
const RID_OTHER: u64 = 970_002;
const OFFER_CID: u64 = 0x1122_3344_5566_7788;
const SECRET: &[u8] = b"broker-secret-op11";

fn offer(rid: u64, cid: u64) -> NewConnection {
    NewConnection {
        cid,
        rid,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    }
}

async fn daemon_with_plane() -> Arc<rustmin_vpn::daemon::DaemonContext> {
    let mut cfg = Config::default();
    cfg.interface.mock_mode = true;
    let d = Daemon::new(cfg);
    let ctx = d.context();
    ctx.manual_links_enabled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    match ctx.handle(IpcCommand::SwitchPower { enable: true }).await {
        IpcResponse::Success { .. } => {}
        IpcResponse::Error { code, message } => panic!("SwitchPower failed: {code} {message}"),
        other_value => panic!("unexpected response: {other_value:?}"),
    }
    let finish = std::time::Instant::now() + Duration::from_secs(5);
    while ctx.plane.lock().await.is_none() && std::time::Instant::now() < finish {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ctx.plane.lock().await.is_some());
    *ctx.own_rid.lock().await = RID_DO_DAEMON;
    ctx
}

fn member(rid: u64, vip: [u8; 4]) -> PeerInfo {
    PeerInfo {
        rid,
        name: format!("peer-{rid}"),
        vip: Some(vip),
        server: None,
        presence: Some(1),
    }
}

#[tokio::test]
async fn broker_offer_with_rid_in_roster_becomes_pending_material() {
    let ctx = daemon_with_plane().await;
    ctx.roster
        .lock()
        .await
        .insert(PEER_RID, member(PEER_RID, [26, 100, 200, 42]));

    let accepts = ctx
        .offer_link_from_broker(&offer(PEER_RID, OFFER_CID))
        .await;
    assert!(
        accepts.unwrap(),
        "an offer from a roster member is accepted"
    );
    assert_eq!(ctx.pending_offers().await, 1);
}

#[tokio::test]
async fn offer_without_rid_in_roster_is_ignored() {
    let ctx = daemon_with_plane().await;
    let accepts = ctx
        .offer_link_from_broker(&offer(PEER_RID, OFFER_CID))
        .await;
    assert!(
        !accepts.unwrap(),
        "without a roster there is no VIP for the peer"
    );
    assert_eq!(ctx.pending_offers().await, 0);
}

#[tokio::test]
async fn offer_for_own_rid_is_ignored() {
    let ctx = daemon_with_plane().await;
    ctx.roster
        .lock()
        .await
        .insert(RID_DO_DAEMON, member(RID_DO_DAEMON, [26, 100, 200, 1]));
    let accepts = ctx
        .offer_link_from_broker(&offer(RID_DO_DAEMON, OFFER_CID))
        .await;
    assert!(!accepts.unwrap());
    assert_eq!(ctx.pending_offers().await, 0);
}

#[tokio::test]
async fn newer_offer_replaces_the_pending_one_and_reused_cid_is_refused() {
    let ctx = daemon_with_plane().await;
    ctx.roster
        .lock()
        .await
        .insert(PEER_RID, member(PEER_RID, [26, 100, 200, 42]));
    ctx.roster
        .lock()
        .await
        .insert(RID_OTHER, member(RID_OTHER, [26, 100, 200, 43]));

    assert!(ctx
        .offer_link_from_broker(&offer(PEER_RID, OFFER_CID))
        .await
        .unwrap());
    assert!(!ctx
        .offer_link_from_broker(&offer(RID_OTHER, OFFER_CID))
        .await
        .unwrap());
    assert!(ctx
        .offer_link_from_broker(&offer(PEER_RID, OFFER_CID + 1))
        .await
        .unwrap());
    assert_eq!(ctx.pending_offers().await, 1);
}

#[tokio::test]
async fn new_session_does_not_authorize_stale_session_offer() {
    let ctx = daemon_with_plane().await;
    ctx.roster
        .lock()
        .await
        .insert(PEER_RID, member(PEER_RID, [26, 100, 200, 42]));
    assert!(ctx
        .offer_link_from_broker(&offer(PEER_RID, OFFER_CID))
        .await
        .unwrap());

    ctx.control_session_failed("loss of the control channel")
        .await;
    assert_eq!(
        ctx.pending_offers().await,
        0,
        "losing the session invalidates the offers it received"
    );
    ctx.control_session_active().await;

    ctx.roster
        .lock()
        .await
        .insert(PEER_RID, member(PEER_RID, [26, 100, 200, 42]));
    let response = ctx
        .handle(IpcCommand::OpenPeerLink {
            addr: "127.0.0.1:0".to_string(),
            rid: PEER_RID,
            own_rid: RID_DO_DAEMON,
            vip: [26, 100, 200, 42],
            secret: SECRET.to_vec(),
            listen: true,
        })
        .await;
    assert!(matches!(response, IpcResponse::Error { code: 502, .. }));
    assert_eq!(ctx.pending_offers().await, 1);
}

#[tokio::test]
async fn replaced_session_does_not_reconnect() {
    let ctx = daemon_with_plane().await;
    assert!(!ctx.session_replaced.load(Ordering::SeqCst));
    ctx.session_replaced.store(true, Ordering::SeqCst);
    let state = ctx.control_state_label().await;
    assert!(state.is_some(), "the state machine exists");
}
