use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::transport::enet_adapter::{EnetAdapter, EnetReader, EnetWriter, QUEUE_CAPACITY};
use rustmin_vpn::transport::enet_channel::EnetChannel;
use rustmin_vpn::transport::PeerTransport;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

const FRAME: usize = 64;
const DEADLINE: Duration = Duration::from_secs(20);

fn framed_record(load: u8) -> [u8; 4 + FRAME] {
    let mut framed_record = [load; 4 + FRAME];
    framed_record[..4].copy_from_slice(&(FRAME as u32).to_be_bytes());
    framed_record
}

fn read_frame(l: &mut impl Read, buf: &mut [u8; FRAME]) -> std::io::Result<usize> {
    let mut bytes = [0; 4 + FRAME];
    let n = l.read(&mut bytes)?;
    if n == 0 {
        return Ok(0);
    }
    assert_eq!(n, bytes.len());
    assert_eq!(bytes, framed_record(bytes[4]));
    buf.copy_from_slice(&bytes[4..]);
    Ok(FRAME)
}

fn frame_of(load: u8) -> Vec<u8> {
    vec![load; FRAME]
}

async fn enet_peer(
) -> Result<(EnetReader, EnetWriter, Arc<tokio::sync::Mutex<EnetChannel>>), anyhow::Error> {
    let nonce = random_nonce().expect("nonce");
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = probe.local_addr().unwrap();
    drop(probe);
    let (a, b) = tokio::join!(
        udp_direct_accept(destination, 0, 0, 0, nonce),
        udp_direct_connect(destination, 0, 0, 0, nonce),
    );
    let (local, far) = (a.expect("acceptor"), b.expect("initiator"));
    let (l, w) = EnetAdapter::new(local).split();
    let long = Arc::new(tokio::sync::Mutex::new(far));
    Ok((l, w, long))
}

fn read_frames(l: &mut impl Read, total: usize) -> (Vec<u8>, bool) {
    let mut seen_list: Vec<u8> = Vec::new();
    let mut buf = [0u8; FRAME];
    let deadline = Instant::now() + DEADLINE;
    let mut complete = false;
    while seen_list.len() < total && Instant::now() < deadline {
        match read_frame(l, &mut buf) {
            Ok(n) if n == FRAME => seen_list.push(buf[0]),
            Ok(0) => break,
            Ok(n) => panic!("partial read: {n}"),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
    if seen_list.len() == total {
        complete = true;
    }
    (seen_list, complete)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_loss_appears_as_gap_not_invented() {
    let (mut l, _w, long) = enet_peer().await.expect("peer ENET");
    let _hand = tokio::spawn({
        let long = Arc::clone(&long);
        async move {
            let mut g = long.lock().await;
            for i in 0..10u8 {
                if i == 3 || i == 7 {
                    continue;
                }
                g.send(frame_of(i)).await.expect("send");
            }
        }
    });
    let (seen_list, complete) = read_frames(&mut l, 8);
    assert!(
        complete,
        "the reader did not see the 8 frames sent: {seen_list:?}"
    );
    assert_eq!(seen_list, vec![0, 1, 2, 4, 5, 6, 8, 9], "the gap must show");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_duplication_arrives_as_two_copies() {
    let (mut l, _w, long) = enet_peer().await.expect("peer ENET");
    let _hand = tokio::spawn({
        let long = Arc::clone(&long);
        async move {
            let mut g = long.lock().await;
            g.send(frame_of(0x11)).await.expect("send");
            g.send(frame_of(0x11)).await.expect("send");
            g.send(frame_of(0x22)).await.expect("send");
        }
    });
    let (seen_list, complete) = read_frames(&mut l, 3);
    assert!(
        complete,
        "the reader did not see the 3 messages: {seen_list:?}"
    );
    assert_eq!(
        seen_list,
        vec![0x11, 0x11, 0x22],
        "the duplicate must arrive"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn application_reordering_arrives_in_send_order() {
    let (mut l, _w, long) = enet_peer().await.expect("peer ENET");
    let _hand = tokio::spawn({
        let long = Arc::clone(&long);
        async move {
            let mut g = long.lock().await;
            for c in [4u8, 2, 3, 0, 1] {
                g.send(frame_of(c)).await.expect("send");
            }
        }
    });
    let (seen_list, complete) = read_frames(&mut l, 5);
    assert!(
        complete,
        "the reader did not see the 5 frames: {seen_list:?}"
    );
    assert_eq!(
        seen_list,
        vec![4, 2, 3, 0, 1],
        "the order of sending must hold"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delay_and_burst_neither_lose_nor_reorder() {
    let (mut l, _w, long) = enet_peer().await.expect("peer ENET");
    let _hand = tokio::spawn({
        let long = Arc::clone(&long);
        async move {
            let mut g = long.lock().await;
            for i in 0..10u8 {
                if i % 2 == 0 {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                g.send(frame_of(i)).await.expect("send");
            }
            for i in 10..20u8 {
                g.send(frame_of(i)).await.expect("send");
            }
        }
    });
    let (seen_list, complete) = read_frames(&mut l, 20);
    assert!(complete, "frames missing: {seen_list:?}");
    assert_eq!(seen_list, (0..20u8).collect::<Vec<u8>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn temporary_peer_outage_recovers_flow() {
    let (mut l, _w, long) = enet_peer().await.expect("peer ENET");
    let _hand = tokio::spawn({
        let long = Arc::clone(&long);
        async move {
            let mut g = long.lock().await;
            for i in 0..5u8 {
                g.send(frame_of(i)).await.expect("send");
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
            for i in 5..10u8 {
                g.send(frame_of(i)).await.expect("send");
            }
        }
    });
    let (seen_list, complete) = read_frames(&mut l, 10);
    assert!(complete, "the flow did not resume: {seen_list:?}");
    assert_eq!(seen_list, (0..10u8).collect::<Vec<u8>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abrupt_peer_termination_closes_without_stalling() {
    let (mut l, mut w, long) = enet_peer().await.expect("peer ENET");
    let hand = tokio::spawn({
        let single = Arc::clone(&long);
        async move {
            let mut g = single.lock().await;
            for i in 0..5u8 {
                g.send(frame_of(i)).await.expect("send");
            }
            drop(g);
            drop(single);
        }
    });
    drop(long);
    let mut buf = [0u8; FRAME];
    let mut seen_list: Vec<u8> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let read_deadline = Instant::now() + Duration::from_secs(5);
    while seen_list.len() < 5 && Instant::now() < read_deadline {
        match read_frame(&mut l, &mut buf) {
            Ok(n) if n == FRAME => seen_list.push(buf[0]),
            Ok(0) => break,
            Ok(n) => panic!("partial read: {n}"),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => break,
        }
    }
    for (i, b) in seen_list.iter().enumerate() {
        assert_eq!(*b, i as u8, "what arrives must arrive intact and in order");
    }
    assert!(seen_list.len() <= 5, "more arrived than was sent");
    println!("ABRUPT_LOSS arrived={} of 5", seen_list.len());
    let drop_start = Instant::now();
    let mut finish = false;
    let mut latency = Duration::ZERO;
    while Instant::now() < deadline {
        let came = match w.write(&framed_record(9)) {
            Ok(_) => None,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Some(e.kind()),
            Err(e) => panic!("write failed unexpectedly: {e}"),
        };
        if came.is_some() {
            finish = true;
            latency = drop_start.elapsed();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(finish, "the writer never learned that the peer dropped");
    println!("ABRUPT_LOSS detection in {latency:?}");
    let _ = hand.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_input_closes_channel_loudly() {
    for size in [0u32, 128 * 1024] {
        let (mut reader, mut writer, _far) = enet_peer().await.expect("peer ENET");
        assert_eq!(writer.write(&[]).unwrap(), 0);
        let error = writer.write(&size.to_be_bytes()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match reader.read(&mut [0; 8]) {
                Ok(0) => break,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "reader without EOF");
                }
                result => panic!("expected EOF, got {result:?}"),
            }
        }
        let error = writer.write(&framed_record(1)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn saturation_with_slow_reader_loses_nothing() {
    let (mut l, _w, long) = enet_peer().await.expect("peer ENET");
    let total = QUEUE_CAPACITY + 40;
    let _hand = tokio::spawn({
        let long = Arc::clone(&long);
        async move {
            let mut g = long.lock().await;
            for i in 0..total {
                g.send(frame_of((i % 251) as u8)).await.expect("send");
            }
        }
    });
    std::thread::sleep(Duration::from_millis(500));
    let (seen_list, complete) = read_frames(&mut l, total);
    assert!(complete, "saturation lost frames: {}", seen_list.len());
    for (i, b) in seen_list.iter().enumerate() {
        assert_eq!(*b, (i % 251) as u8, "the order breaks at {i}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopped_pump_does_not_spin_on_closed_loop() {
    const ALONE: &str = "ENET_PUMP_ALONE";
    // The pump is found by its thread name, so no other test may run in the same process.
    if std::env::var_os(ALONE).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "stopped_pump_does_not_spin_on_closed_loop"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{text}");
        return;
    }
    let (reader, writer, _far) = enet_peer().await.expect("ENET pair");
    let limit = Duration::from_secs(1);
    let start = Instant::now();
    while find_tid("enet-adapter").is_none() {
        assert!(start.elapsed() < limit, "no pump to observe");
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(reader);
    drop(writer);
    let closed = Instant::now();
    while find_tid("enet-adapter").is_some() {
        assert!(closed.elapsed() < limit, "the pump still runs");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn find_tid(name: &str) -> Option<i32> {
    for e in std::fs::read_dir("/proc/self/task").ok()? {
        let e = e.ok()?;
        if std::fs::read_to_string(e.path().join("comm"))
            .map(|c| c.trim() == name)
            .unwrap_or(false)
        {
            return e.file_name().to_string_lossy().parse().ok();
        }
    }
    None
}
