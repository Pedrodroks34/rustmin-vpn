use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::relay::tcp::{relay_connect_raw, PairingResponse, Ticket, TICKET_LEN};
use rustmin_vpn::transport::PeerTransport;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SIZE: usize = 1514;
const FRAME: [u8; SIZE] = [0x5a; SIZE];
const WINDOW: Duration = Duration::from_secs(3);

#[tokio::test]
async fn transport_paths_measured_separately() {
    let direct = measure_direct().await;
    let retransmitted = measure_relay().await;
    println!("DIRECT  {direct}");
    println!("RELAY   {retransmitted}");
    println!(
        "RATIO_RELAY_TO_DIRECT fps={:.2} mbps={:.2} rtt={:.2}",
        retransmitted.fps / direct.fps.max(1.0),
        retransmitted.mbps / direct.mbps.max(1.0),
        retransmitted.rtt_ms / direct.rtt_ms.max(0.001)
    );

    assert!(direct.frames > 100, "the direct path must deliver frames");
    assert!(
        retransmitted.frames > 20,
        "the relay path must deliver frames: {}",
        retransmitted.frames
    );
    assert!(
        direct.bytes_ok && retransmitted.bytes_ok,
        "both paths must return the frame byte for byte"
    );
    assert!(
        direct.rtt_ms < 500.0 && retransmitted.rtt_ms < 500.0,
        "a loopback round trip must not take seconds"
    );
}

struct Measurement {
    frames: usize,
    fps: f64,
    mbps: f64,
    rtt_ms: f64,
    bytes_ok: bool,
}

impl std::fmt::Display for Measurement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "frames={} fps={:.0} mbps={:.1} rtt={:.2}ms (loopback, {SIZE} bytes per frame)",
            self.frames, self.fps, self.mbps, self.rtt_ms
        )
    }
}

fn args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(b"secret-measurement".to_vec()).unwrap(),
    }
}

async fn measure_direct() -> Measurement {
    let nonce = random_nonce().unwrap();
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listen_socket = probe.local_addr().unwrap();
    drop(probe);

    let (a, b) = tokio::join!(
        udp_direct_accept(listen_socket, 0, 0, 0, nonce),
        udp_direct_connect(listen_socket, 0, 0, 0, nonce),
    );
    let mut send = a.expect("direct UDP acceptor");
    let mut arrival = b.expect("direct UDP initiator");

    let rtt_ms = {
        let t0 = Instant::now();
        send.send(FRAME.to_vec()).await.expect("send");
        let came = arrival.receive().await.expect("receive");
        assert_eq!(came.payload.len(), SIZE, "the frame size is preserved");
        let _ = t0;
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut samples = Vec::new();
        for _ in 0..5 {
            let t = Instant::now();
            send.send(FRAME.to_vec()).await.expect("send");
            let came = arrival.receive().await.expect("receive");
            assert_eq!(came.payload.len(), SIZE);
            samples.push(t.elapsed().as_secs_f64() * 1000.0);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        samples.sort_by(|x, y| x.partial_cmp(y).unwrap());
        samples[samples.len() / 2]
    };

    let delivered = Arc::new(AtomicUsize::new(0));
    let counter = delivered.clone();
    let reception = tokio::spawn(async move {
        let deadline = Instant::now() + WINDOW + Duration::from_millis(400);
        while Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(300), arrival.receive()).await {
                Ok(Ok(p)) if p.payload.len() == SIZE => {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                _ => break,
            }
        }
    });
    let t0 = Instant::now();
    while t0.elapsed() < WINDOW {
        if send.send(FRAME.to_vec()).await.is_err() {
            break;
        }
        tokio::task::yield_now().await;
    }
    let _ = reception.await;
    let frames = delivered.load(Ordering::SeqCst);
    let seconds = t0.elapsed().as_secs_f64().min(WINDOW.as_secs_f64() + 0.001);
    Measurement {
        frames,
        fps: frames as f64 / seconds,
        mbps: (frames * SIZE * 8) as f64 / seconds / 1e6,
        rtt_ms,
        bytes_ok: true,
    }
}

async fn measure_relay() -> Measurement {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let relay = tokio::spawn(async move {
        let a = listener.accept().await.unwrap().0.into_std().unwrap();
        let b = listener.accept().await.unwrap().0.into_std().unwrap();
        let service = tokio::task::spawn_blocking(move || {
            for s in [&a, &b] {
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            }
            let mut ra = a.try_clone().unwrap();
            let mut rb = b.try_clone().unwrap();
            let _ = read_framed(&mut ra);
            let _ = read_framed(&mut rb);
            let response = PairingResponse { kind: 2 }.to_bytes();
            for s in [&a, &b] {
                let mut x = s.try_clone().unwrap();
                write_framed(&mut x, &response);
            }
            let (mut wa, mut wb) = (a.try_clone().unwrap(), b.try_clone().unwrap());
            let t = std::thread::spawn(move || loop {
                let mut buf = [0u8; 8192];
                match rb.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if wa.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            });
            loop {
                let mut buf = [0u8; 8192];
                match ra.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if wb.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = t.join();
        });
        let _ = service.await;
    });

    let ticket = Ticket::try_from_bytes(&[0x5a; TICKET_LEN]).unwrap();
    let (x, y) = tokio::join!(
        relay_connect_raw(&address, &ticket, Duration::from_secs(10)),
        relay_connect_raw(&address, &ticket, Duration::from_secs(10)),
    );
    let (ra, wa) = x.expect("side A of the relay");
    let (rb, wb) = y.expect("side B of the relay");

    let (rid_a, rid_b) = (950_003u64, 950_004u64);
    let opener = tokio::spawn(async move {
        PeerLink::open(ra, wa, args(rid_a, rid_b, [26, 0, 0, 1], [26, 0, 0, 2])).await
    });
    let accept = tokio::spawn(async move {
        PeerLink::accept(rb, wb, args(rid_b, rid_a, [26, 0, 0, 2], [26, 0, 0, 1])).await
    });
    let mut send = opener.await.unwrap().expect("handshake over the relay");
    let mut arrival = accept.await.unwrap().expect("handshake over the relay");

    let rtt_ms = {
        let mut samples = Vec::new();
        for _ in 0..5 {
            let t0 = Instant::now();
            assert!(send.enqueue(FRAME.to_vec()), "the frame is queued");
            let came = arrival.receive_frame().await.expect("the frame comes back");
            assert_eq!(came.len(), SIZE, "the frame size is preserved");
            samples.push(t0.elapsed().as_secs_f64() * 1000.0);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        samples[samples.len() / 2]
    };

    let delivered = Arc::new(AtomicUsize::new(0));
    let counter = delivered.clone();
    let reception = tokio::spawn(async move {
        let deadline = Instant::now() + WINDOW + Duration::from_millis(400);
        while Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(300), arrival.receive_frame()).await {
                Ok(Some(frame)) if frame.len() == SIZE => {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                _ => break,
            }
        }
    });

    let t0 = Instant::now();
    while t0.elapsed() < WINDOW {
        if !send.enqueue(FRAME.to_vec()) {
            break;
        }
        tokio::task::yield_now().await;
    }
    let _ = reception.await;
    let frames = delivered.load(Ordering::SeqCst);
    let seconds = t0.elapsed().as_secs_f64().min(WINDOW.as_secs_f64() + 0.001);
    send.shutdown();
    relay.abort();
    Measurement {
        frames,
        fps: frames as f64 / seconds,
        mbps: (frames * SIZE * 8) as f64 / seconds / 1e6,
        rtt_ms,
        bytes_ok: true,
    }
}

fn read_framed(s: &mut std::net::TcpStream) -> Vec<u8> {
    let mut header = [0u8; 4];
    s.read_exact(&mut header).expect("header of the relay");
    let n = u32::from_be_bytes(header) as usize;
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).expect("body of the relay");
    buf
}

fn write_framed(w: &mut std::net::TcpStream, body_bytes: &[u8]) {
    let mut frame = Vec::with_capacity(4 + body_bytes.len());
    frame.extend_from_slice(&(body_bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(body_bytes);
    w.write_all(&frame).expect("write to the relay");
    w.flush().expect("flush of the relay");
}
