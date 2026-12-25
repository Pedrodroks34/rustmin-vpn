use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::{self, Mac, NodeAddr};
use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::tunnel::tap::{AnyTap, MockTap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RID_ME: u64 = 930_001;
const SECRET: &[u8] = b"secret-performance";
const VIP_ME: [u8; 4] = [26, 0, 0, 1];
const FRAME_SIZE: usize = 1514;

fn mac_for_vip(vip: [u8; 4]) -> Mac {
    ethernet::mac_for_vip(vip)
}

fn args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    }
}

fn plane() -> Arc<DataPlane> {
    let (tap, _endpoint) = MockTap::new();
    let tap_local = Arc::new(LocalTap {
        device: Arc::new(AnyTap::Mock(tap)),
        mtu: 1500,
    });
    Arc::new(DataPlane::new(
        NodeAddr::new(mac_for_vip(VIP_ME), VIP_ME),
        RID_ME,
        tap_local,
    ))
}

fn frame_for(vip: [u8; 4], mark: u8) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAME_SIZE);
    frame.extend_from_slice(&mac_for_vip(vip));
    frame.extend_from_slice(&mac_for_vip(VIP_ME));
    frame.extend_from_slice(&0x0806u16.to_be_bytes());
    frame.extend_from_slice(&0x0001u16.to_be_bytes());
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(6);
    frame.push(4);
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&mac_for_vip(VIP_ME));
    frame.extend_from_slice(&VIP_ME);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&vip);
    frame.resize(FRAME_SIZE, mark);
    frame
}

struct Measurement {
    links: usize,
    frames: usize,
    bytes: usize,
    fps: f64,
    mbps: f64,
    handshake_ms: f64,
}

async fn measure(n_peers: usize) -> Measurement {
    let plane = plane();
    let mut counter_set: Vec<Arc<AtomicUsize>> = Vec::new();
    let stop = Arc::new(AtomicBool::new(false));

    let hs_start = Instant::now();
    for i in 0..n_peers {
        let other_vip = [26, 0, 0, (i + 2) as u8];
        let other_rid = RID_ME + 1 + i as u64;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap();
        let connected = tokio::net::TcpStream::connect(port).await.unwrap();
        let (r, w) = split_tcp(connected.into_std().unwrap()).unwrap();
        let opener = tokio::spawn(async move {
            PeerLink::open(r, w, args(other_rid, RID_ME, other_vip, VIP_ME)).await
        });
        let (stream, _) = listener.accept().await.unwrap();
        let (r, w) = split_tcp(stream.into_std().unwrap()).unwrap();
        let secret = PeerSecret::new(SECRET.to_vec()).unwrap();
        let rid = plane
            .accept_link(r, w, other_rid, other_vip, secret)
            .await
            .expect("handshake");
        assert_eq!(rid, other_rid);
        let another = opener.await.unwrap().unwrap();

        let counter = Arc::new(AtomicUsize::new(0));
        counter_set.push(Arc::clone(&counter));
        let stop_drain = Arc::clone(&stop);
        tokio::spawn(async move {
            let mut another = another;
            loop {
                if stop_drain.load(Ordering::SeqCst) {
                    return;
                }
                match tokio::time::timeout(Duration::from_millis(100), another.receive_frame())
                    .await
                {
                    Ok(Some(frame)) => {
                        assert_eq!(frame.len(), FRAME_SIZE, "the frame must arrive whole");
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    Ok(None) => return,
                    Err(_) => continue,
                }
            }
        });
    }
    let handshake_ms = hs_start.elapsed().as_secs_f64() * 1000.0;

    let start = Instant::now();
    let window = Duration::from_secs(2);
    let production_end = start + window;
    for i in 0..n_peers {
        let other_vip = [26, 0, 0, (i + 2) as u8];
        let prod_plane = Arc::clone(&plane);
        tokio::spawn(async move {
            let mut k = 0usize;
            while Instant::now() < production_end {
                prod_plane.from_local(&frame_for(other_vip, (k % 251) as u8));
                k += 1;
                if k.is_multiple_of(64) {
                    tokio::task::yield_now().await;
                }
            }
        });
    }

    tokio::time::sleep(window + Duration::from_millis(400)).await;
    stop.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let delivered: usize = counter_set.iter().map(|c| c.load(Ordering::SeqCst)).sum();
    let plane_measurements2 = plane.counters();
    println!(
        "  detail: dispatched={} dropped={} delivered={delivered}",
        plane_measurements2.frames_dispatched.load(Ordering::SeqCst),
        plane_measurements2.link_drops.load(Ordering::SeqCst)
    );
    Measurement {
        links: n_peers,
        frames: delivered,
        bytes: delivered * FRAME_SIZE,
        fps: delivered as f64 / window.as_secs_f64(),
        mbps: (delivered * FRAME_SIZE * 8) as f64 / window.as_secs_f64() / 1e6,
        handshake_ms,
    }
}

#[tokio::test]
async fn live_path_performance_with_several_peers() {
    let mut counters = Vec::new();
    for n in [2usize, 3, 5] {
        counters.push(measure(n).await);
    }

    println!("PERFORMANCE (frames of {FRAME_SIZE} bytes, loopback TCP)");
    for m in &counters {
        println!(
            "PEERS={} frames={} bytes={} fps={:.0} mbps={:.1} handshake={:.1}ms",
            m.links, m.frames, m.bytes, m.fps, m.mbps, m.handshake_ms
        );
    }

    for m in &counters {
        assert!(
            m.frames > 0,
            "with {} peers no frame was delivered: the live path is stalled",
            m.links
        );
        assert!(
            m.fps > 200.0,
            "with {} peers the live path only reached {:.0} fps: this is a severe degradation, \
             not a reference number to hit",
            m.links,
            m.fps
        );
        assert!(
            m.handshake_ms < 5_000.0,
            "a peer took {:.0} ms to come up",
            m.handshake_ms
        );
    }

    let ratio = counters[0].fps / counters[counters.len() - 1].fps;
    println!("SCALE fps(2 peers)/fps(5 peers) = {ratio:.2}");
    assert!(
        ratio < 10.0,
        "going from 2 to 5 peers cost {ratio:.1}x throughput: serious contention, \
         worth investigating before optimizing"
    );
}
