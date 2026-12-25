use anyhow::Result;
use rustmin_vpn::config::Config;
use rustmin_vpn::daemon::Daemon;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::{mac_for_vip, NodeAddr};
use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::tunnel::tap::MockTap;
use std::sync::Arc;

const RID_ME: u64 = 930_001;
const PEER_RID: u64 = 930_002;
const VIP_ME: [u8; 4] = [26, 30, 0, 1];
const PEER_VIP: [u8; 4] = [26, 30, 0, 2];
const SECRET: &[u8] = b"secret-isolation-networks";

fn args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    }
}

async fn loopback_peer() -> Result<(PeerLink, PeerLink)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let connected = tokio::net::TcpStream::connect(addr).await?;
    let (r, w) = split_tcp(connected.into_std()?)?;
    let opener = tokio::spawn(async move {
        PeerLink::open(r, w, args(RID_ME, PEER_RID, VIP_ME, PEER_VIP)).await
    });
    let (stream, _) = listener.accept().await?;
    let (r, w) = split_tcp(stream.into_std()?)?;
    let responder = tokio::spawn(async move {
        PeerLink::accept(r, w, args(PEER_RID, RID_ME, PEER_VIP, VIP_ME)).await
    });
    Ok((opener.await??, responder.await??))
}

fn plane_with_mock() -> Arc<DataPlane> {
    let (tap, _endpoint) = MockTap::new();
    let tap_local = Arc::new(LocalTap {
        device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)),
        mtu: 1500,
    });
    let local_node = NodeAddr::new(mac_for_vip(VIP_ME), VIP_ME);
    Arc::new(DataPlane::new(local_node, RID_ME, tap_local))
}

fn ipv4_frame_to(dst: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&mac_for_vip(dst));
    frame.extend_from_slice(&mac_for_vip(VIP_ME));
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&20u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 1;
    ip[12..16].copy_from_slice(&VIP_ME);
    ip[16..20].copy_from_slice(&dst);
    let ck = rustmin_vpn::ethernet::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame.extend_from_slice(&ip);
    let payload_len = 60 - 14 - 20;
    frame.extend_from_slice(&vec![0xa5u8; payload_len]);
    frame
}

#[tokio::test]
async fn leaving_network_drops_plane_and_revokes_forwarding_authorization() -> Result<()> {
    let mut cfg = Config::default();
    cfg.interface.mock_mode = true;
    let daemon = Daemon::new(cfg);
    let ctx = daemon.context();

    let plane = plane_with_mock();
    let (my, _other) = loopback_peer().await?;
    plane.register(my);
    *ctx.plane.lock().await = Some(plane.clone());

    let before = plane.from_local(&ipv4_frame_to(PEER_VIP));
    assert!(
        before > 0,
        "before leaving, forwarding to the peer must be authorized: {}",
        before
    );
    assert!(
        plane.link(PEER_RID).is_some(),
        "the peer must be registered beforehand"
    );

    ctx.tear_down_plane().await;

    assert!(
        ctx.plane.lock().await.is_none(),
        "the daemon must no longer hold a plane after leaving"
    );
    assert!(plane.closing(), "the plane must be closed after leaving");
    assert!(
        plane.rids().is_empty(),
        "no peer may remain: {:?}",
        plane.rids()
    );
    assert!(
        plane.link(PEER_RID).is_none(),
        "the peer that left must be removed"
    );
    let after = plane.from_local(&ipv4_frame_to(PEER_VIP));
    assert_eq!(
        after, 0,
        "after leaving, no forwarding to the departed peer may survive"
    );
    Ok(())
}
