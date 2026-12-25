use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::mac_for_vip;
use rustmin_vpn::ethernet::NodeAddr;
use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::tunnel::tap::{AnyTap, MockTap};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

const RID_BASE: u64 = 32_000_000;
const SECRET: &[u8] = b"secret-multi-peer";

fn vip_of(i: usize) -> [u8; 4] {
    [26, 32, 0, i as u8]
}

fn rid_of(i: usize) -> u64 {
    RID_BASE + i as u64
}

fn test_plane() -> (
    Arc<DataPlane>,
    Arc<rustmin_vpn::tunnel::tap::MockTapEndpoint>,
) {
    let vip_hub = vip_of(0);
    let (tap, endpoint) = MockTap::new();
    let plane = Arc::new(DataPlane::new(
        NodeAddr::new(mac_for_vip(vip_hub), vip_hub),
        rid_of(0),
        Arc::new(LocalTap {
            device: Arc::new(AnyTap::Mock(tap)),
            mtu: 1500,
        }),
    ));
    (plane, endpoint)
}

fn frame(dst_vip: [u8; 4], src_vip: [u8; 4], load: u8) -> Vec<u8> {
    let mut frame_bytes = Vec::new();
    frame_bytes.extend_from_slice(&mac_for_vip(dst_vip));
    frame_bytes.extend_from_slice(&mac_for_vip(src_vip));
    frame_bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&46u16.to_be_bytes());
    ip[8] = 64;
    ip[12..16].copy_from_slice(&src_vip);
    ip[16..20].copy_from_slice(&dst_vip);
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

async fn proof_n_peers(n: usize) -> Result<(usize, usize, usize, usize)> {
    let (plane, _endpoint) = test_plane();
    let mut remote_peers: Vec<(u64, [u8; 4], PeerLink)> = Vec::new();

    for i in 1..=n {
        let peer_rid = rid_of(i);
        let peer_vip = vip_of(i);
        let (peer_hub, remote_peer) =
            loopback_peer(rid_of(0), peer_rid, vip_of(0), peer_vip).await?;
        let rid = plane.register(peer_hub);
        assert_eq!(rid, peer_rid);
        remote_peers.push((peer_rid, peer_vip, remote_peer));
    }

    assert_eq!(plane.rids().len(), n, "the plane has exactly {n} peers");

    let mut delivered = 0usize;
    let mut bytes = 0usize;

    for (peer_rid, peer_vip, remote_peer) in &mut remote_peers {
        let load = (*peer_rid as u8).wrapping_add(0x30);
        let frame_bytes = frame(*peer_vip, vip_of(0), load);
        let before: HashMap<u64, (u64, u64)> = plane
            .rids()
            .into_iter()
            .filter_map(|rid| plane.view(rid).map(|v| (rid, (v.rx_bytes, v.tx_bytes))))
            .collect();
        let n_delivery = plane.from_local(&frame_bytes);
        assert_eq!(
            n_delivery, 1,
            "a single peer receives the frame for {peer_vip:?}"
        );
        delivered += n_delivery;
        bytes += frame_bytes.len();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = None;
        while Instant::now() < deadline {
            if let Ok(Some(qv)) =
                tokio::time::timeout(Duration::from_millis(100), remote_peer.receive_frame()).await
            {
                received = Some(qv);
                break;
            }
        }
        let received = received.ok_or_else(|| {
            anyhow::anyhow!(
                "peer {peer_rid} did not receive a frame: dead={} rx={} tx={}",
                remote_peer.is_dead(),
                remote_peer
                    .rx_bytes
                    .load(std::sync::atomic::Ordering::SeqCst),
                remote_peer
                    .tx_bytes
                    .load(std::sync::atomic::Ordering::SeqCst)
            )
        })?;
        assert_eq!(received.last(), Some(&load));

        tokio::time::sleep(Duration::from_millis(100)).await;
        let after: HashMap<u64, (u64, u64)> = plane
            .rids()
            .into_iter()
            .filter_map(|rid| plane.view(rid).map(|v| (rid, (v.rx_bytes, v.tx_bytes))))
            .collect();
        for rid in plane.rids() {
            let (rx_a, tx_a) = before.get(&rid).copied().unwrap_or((0, 0));
            let (rx_d, tx_d) = after.get(&rid).copied().unwrap_or((0, 0));
            if rid == *peer_rid {
                assert!(
                    tx_d >= tx_a + frame_bytes.len() as u64,
                    "peer {peer_rid} did not receive the frame on the channel"
                );
                let _ = rx_d;
                let _ = rx_a;
            } else {
                assert_eq!(
                    tx_d, tx_a,
                    "peer {rid} received a frame addressed to {peer_vip:?}"
                );
                assert_eq!(
                    rx_d, rx_a,
                    "peer {rid} received ingress addressed to {peer_vip:?}"
                );
            }
        }
    }

    let mut broadcast = frame([224, 0, 0, 1], vip_of(0), 0xb1);
    if let Some(group_mac2) = rustmin_vpn::ethernet::group_mac_for_ip([224, 0, 0, 1]) {
        broadcast[0..6].copy_from_slice(&group_mac2);
    }
    let n_broadcast = plane.from_local(&broadcast);
    assert_eq!(n_broadcast, n, "broadcast reaches all {n} peers");

    let removed_rid = remote_peers.last().map(|(r, _, _)| *r).unwrap_or(0);
    let removed = plane.remove(removed_rid);
    assert!(removed.is_some(), "active peer removed");
    let rids = plane.rids();
    assert_eq!(rids.len(), n - 1, "removal leaves {} peers", n - 1);

    let removed_vip = remote_peers
        .last()
        .map(|(_, v, _)| *v)
        .unwrap_or([26, 32, 0, 1]);
    let (new_hub, new_remote) =
        loopback_peer(rid_of(0), removed_rid, vip_of(0), removed_vip).await?;
    let rid = plane.register(new_hub);
    assert_eq!(rid, removed_rid);
    assert_eq!(
        plane.rids().len(),
        n,
        "reconnect leaves no duplicate or stale entry"
    );
    if let Some(p) = remote_peers.last_mut() {
        p.2 = new_remote;
    }

    Ok((delivered, bytes, 1usize, 1usize))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn scale_2_3_5_10_peers() -> Result<()> {
    let mut results = Vec::new();
    for n in [2usize, 3, 5, 10] {
        let result = tokio::time::timeout(Duration::from_secs(60), proof_n_peers(n)).await;
        match result {
            Ok(Ok((delivered, bytes, removed_items, reconnected))) => {
                println!(
                    "MULTI peers={n} delivered={delivered} bytes={bytes} removed={removed_items} reconnected={reconnected}"
                );
                results.push((n, delivered, bytes, removed_items, reconnected));
            }
            Ok(Err(e)) => {
                eprintln!("MULTI peers={n} INCOMPLETE {e}");
                return Err(e);
            }
            Err(_) => {
                eprintln!("MULTI peers={n} TIMEOUT 60s");
                anyhow::bail!("scale {n}: timeout");
            }
        }
    }

    assert_eq!(results.len(), 4);
    println!("MULTI_OK peers=2,3,5,10");
    Ok(())
}
