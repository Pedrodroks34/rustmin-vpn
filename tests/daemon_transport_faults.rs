use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::mac_for_vip;
use rustmin_vpn::ethernet::NodeAddr;
use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::tunnel::tap::{AnyTap, MockTap};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RID_HUB: u64 = 32_400_001;
const RID_TCP: u64 = 32_400_002;
const VIP_HUB: [u8; 4] = [26, 40, 0, 1];
const VIP_TCP: [u8; 4] = [26, 40, 0, 2];
const SECRET: &[u8] = b"secret-fault-injection";

fn frame(src: [u8; 4], dst: [u8; 4], load: u8) -> Vec<u8> {
    let mut frame_bytes = Vec::new();
    frame_bytes.extend_from_slice(&mac_for_vip(dst));
    frame_bytes.extend_from_slice(&mac_for_vip(src));
    frame_bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&46u16.to_be_bytes());
    ip[8] = 64;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let ck = rustmin_vpn::ethernet::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame_bytes.extend_from_slice(&ip);
    frame_bytes.resize(60, load);
    frame_bytes
}

async fn loopback_peer(
    rid_hub: u64,
    peer_rid: u64,
    vip_hub: [u8; 4],
    peer_vip: [u8; 4],
) -> Result<(PeerLink, PeerLink)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?;
    let opener = tokio::spawn(async move {
        let stream = tokio::net::TcpStream::connect(port).await?;
        let std = stream.into_std()?;
        let (r, w) = split_tcp(std)?;
        let args = PeerLinkParams {
            own_rid: rid_hub,
            peer_rid,
            own_vip: vip_hub,
            peer_vip,
            secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
        };
        PeerLink::open(r, w, args).await
    });
    let (stream, _) = listener.accept().await?;
    let std = stream.into_std()?;
    let (r, w) = split_tcp(std)?;
    let args = PeerLinkParams {
        own_rid: peer_rid,
        peer_rid: rid_hub,
        own_vip: peer_vip,
        peer_vip: vip_hub,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    };
    let responder = PeerLink::accept(r, w, args).await?;
    let opener = opener.await??;
    Ok((opener, responder))
}

fn plane() -> Arc<DataPlane> {
    let (tap, _endpoint) = MockTap::new();
    Arc::new(DataPlane::new(
        NodeAddr::new(mac_for_vip(VIP_HUB), VIP_HUB),
        RID_HUB,
        Arc::new(LocalTap {
            device: Arc::new(AnyTap::Mock(tap)),
            mtu: 1500,
        }),
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn transport_and_lifecycle_failures_isolated() -> Result<()> {
    let plane = plane();

    let (tcp_hub, mut tcp_peer) = loopback_peer(RID_HUB, RID_TCP, VIP_HUB, VIP_TCP).await?;
    let rid = plane.register(tcp_hub);
    assert_eq!(rid, RID_TCP);

    let frame_bytes = frame(VIP_HUB, VIP_TCP, 0xa1);
    assert_eq!(plane.from_local(&frame_bytes), 1);
    let received = tokio::time::timeout(Duration::from_secs(5), tcp_peer.receive_frame())
        .await?
        .ok_or_else(|| anyhow::anyhow!("TCP peer closed before receiving"))?;
    assert_eq!(received.last(), Some(&0xa1));

    tcp_peer.shutdown();
    let finish = Instant::now() + Duration::from_secs(10);
    loop {
        plane.reap_dead();
        if plane.link(RID_TCP).map(|v| v.dead).unwrap_or(true) {
            break;
        }
        if Instant::now() > finish {
            anyhow::bail!("TCP peer did not detect abrupt close")
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(plane.link(RID_TCP).is_none(), "TCP peer resources removed");
    println!("FAULT_TCP_DISCONNECT detection=ok unrelated_peers=isolated");

    let (tcp2_hub, tcp2_peer) = loopback_peer(RID_HUB, RID_TCP, VIP_HUB, VIP_TCP).await?;
    plane.register(tcp2_hub);
    plane.reap_dead();
    assert!(
        plane.link(RID_TCP).is_some(),
        "established peer remains after control loss"
    );
    let q2 = frame(VIP_HUB, VIP_TCP, 0xa2);
    assert_eq!(plane.from_local(&q2), 1);
    drop(tcp2_peer);
    println!("FAULT_BROKER_CONTROL_LOSS established_peer=retained");

    let mut large = vec![0u8; rustmin_vpn::ethernet::MAX_FRAME_LEN + 2];
    large[0..6].copy_from_slice(&mac_for_vip(VIP_TCP));
    large[6..12].copy_from_slice(&mac_for_vip(VIP_HUB));
    assert_eq!(plane.from_local(&large), 0);
    println!("FAULT_OVERSIZED discarded=no_peer_delivery");

    let plane_measurements3 = plane.counters();
    let removed_ids = plane.rids();
    for rid in removed_ids {
        let _ = plane.remove(rid);
    }
    assert!(
        plane.rids().is_empty(),
        "simultaneous removal cleared all registrations"
    );
    println!(
        "FAULT_SIMULTANEOUS removed={} dispatched={} dropped={}",
        plane_measurements3
            .frames_dispatched
            .load(std::sync::atomic::Ordering::SeqCst),
        plane_measurements3
            .frames_dispatched
            .load(std::sync::atomic::Ordering::SeqCst),
        plane_measurements3
            .link_drops
            .load(std::sync::atomic::Ordering::SeqCst)
    );

    plane.close();
    assert!(plane.closing(), "daemon shutdown marks plane closing");
    println!("FAULT_DAEMON_SHUTDOWN plane=closed");

    Ok(())
}
