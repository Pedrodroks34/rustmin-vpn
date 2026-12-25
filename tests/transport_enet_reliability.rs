use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::transport::enet_adapter::{EnetAdapter, EnetReader, EnetWriter, QUEUE_CAPACITY};
use rustmin_vpn::transport::enet_channel::EnetChannel;
use rustmin_vpn::transport::PeerTransport;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const FRAME: usize = 64;
const DEADLINE: Duration = Duration::from_secs(20);

async fn drain_far(long: &Arc<tokio::sync::Mutex<EnetChannel>>, total: usize) -> usize {
    let mut seen_list = 0usize;
    let mut g = long.lock().await;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while seen_list < total && std::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), g.receive()).await {
            Ok(Ok(packet)) => {
                assert_eq!(packet.payload, frame_of(seen_list as u8));
                seen_list += 1;
            }
            _ => break,
        }
    }
    seen_list
}

fn write_all_bytes(w: &mut impl Write, data: &[u8]) -> std::io::Result<()> {
    let deadline = Instant::now() + DEADLINE;
    let mut step = Duration::from_micros(200);
    let mut rest = data;
    while !rest.is_empty() {
        match w.write(rest) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write of zero bytes",
                ))
            }
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "the write blocked for too long",
                    ));
                }
                std::thread::sleep(step);
                if step < Duration::from_millis(2) {
                    step *= 2;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn process_threads() -> usize {
    std::fs::read_dir("/proc/self/task")
        .map(|d| d.count())
        .unwrap_or(0)
}

async fn enet_peer() -> Result<(EnetReader, EnetWriter, EnetChannel), anyhow::Error> {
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
    Ok((l, w, far))
}

fn log_text(load: u8) -> [u8; 4 + FRAME] {
    let mut log_text = [load; 4 + FRAME];
    log_text[..4].copy_from_slice(&(FRAME as u32).to_be_bytes());
    log_text
}

fn read_frame(l: &mut impl Read, buf: &mut [u8; FRAME]) -> std::io::Result<usize> {
    let mut bytes = [0; 4 + FRAME];
    let n = l.read(&mut bytes)?;
    if n == 0 {
        return Ok(0);
    }
    assert_eq!(n, bytes.len());
    assert_eq!(bytes, log_text(bytes[4]));
    buf.copy_from_slice(&bytes[4..]);
    Ok(FRAME)
}

fn frame_of(load: u8) -> Vec<u8> {
    vec![load; FRAME]
}

fn far_producer(
    far: EnetChannel,
    total: usize,
    vary: bool,
) -> (
    Arc<tokio::sync::Mutex<EnetChannel>>,
    tokio::task::JoinHandle<()>,
) {
    let long = Arc::new(tokio::sync::Mutex::new(far));
    let cable = Arc::clone(&long);
    let hand = tokio::spawn(async move {
        for i in 0..total {
            let mut g = cable.lock().await;
            if g.send(frame_of(if vary { i as u8 } else { 0xbb }))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    (long, hand)
}

struct LiveWriter {
    hand: std::thread::JoinHandle<()>,
}

impl LiveWriter {
    fn new(mut w: EnetWriter, total: usize, interval: Duration) -> Self {
        Self {
            hand: std::thread::spawn(move || {
                for i in 0..total {
                    write_all_bytes(&mut w, &log_text(i as u8)).expect("write");
                    if !interval.is_zero() {
                        std::thread::sleep(interval);
                    }
                }
                std::thread::park();
            }),
        }
    }

    fn release(self) {
        self.hand.thread().unpark();
        self.hand.join().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_producer_never_loses_frame() {
    let (mut l, w, far) = enet_peer().await.expect("peer ENET");
    let total = QUEUE_CAPACITY + 24;
    let writes = LiveWriter::new(w, total, Duration::ZERO);
    let (_far_alive, far_handle) = far_producer(far, total, true);
    let mut seen_list = 0usize;
    let mut buf = [0u8; FRAME];
    let deadline = Instant::now() + DEADLINE;
    while seen_list < total && Instant::now() < deadline {
        match read_frame(&mut l, &mut buf) {
            Ok(n) => {
                assert_eq!(n, FRAME, "the adapter must not split the frame");
                seen_list += 1;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
    assert_eq!(
        seen_list, total,
        "the remote producer's data did not arrive whole"
    );
    let from_other_side = drain_far(&_far_alive, total).await;
    assert_eq!(
        from_other_side, total,
        "the local egress did not arrive whole on the other side"
    );
    writes.release();
    let _ = far_handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_consumer_does_not_stall() {
    let (mut l, w, far) = enet_peer().await.expect("peer ENET");
    let total = 40usize;
    let writes = LiveWriter::new(w, total, Duration::from_millis(5));
    let (_far_alive, far_handle) = far_producer(far, total, false);
    let mut seen_list = 0usize;
    let mut buf = [0u8; FRAME];
    let mut empty = 0usize;
    let deadline = Instant::now() + DEADLINE;
    while seen_list < total && Instant::now() < deadline {
        match read_frame(&mut l, &mut buf) {
            Ok(n) if n == FRAME => seen_list += 1,
            Ok(n) => panic!("unexpected partial read: {n}"),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                empty += 1;
                assert!(empty < 20_000, "reader spinning without waiting");
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
    assert_eq!(
        seen_list, total,
        "the slow producer did not deliver everything"
    );
    writes.release();
    let _ = far_handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_queue_applies_backpressure_and_keeps_pending() {
    let total = QUEUE_CAPACITY + 8;
    let mut attempt = 0;
    // The other thread can empty the queue while the burst runs, and then more frames fit.
    // A burst that it did not disturb shows the capacity. A larger queue fails every time.
    let (mut l, _w, _far_alive, far_handle) = loop {
        let (l, mut w, far) = enet_peer().await.expect("peer ENET");
        let (far_alive, far_handle) = far_producer(far, total, true);

        std::thread::sleep(Duration::from_millis(400));

        let mut blocks = 0usize;
        let mut accepted = 0usize;
        for _ in 0..(QUEUE_CAPACITY + 40) {
            match w.write(&log_text(0xee)) {
                Ok(_) => accepted += 1,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => blocks += 1,
                Err(e) => panic!("unexpected write: {e}"),
            }
        }
        println!("QUEUE_FULL accepted={accepted} blocks={blocks}");
        if blocks > 0 && accepted <= QUEUE_CAPACITY {
            break (l, w, far_alive, far_handle);
        }
        attempt += 1;
        assert!(
            attempt < 10,
            "the queue exceeded its capacity in every burst: {accepted}"
        );
    };

    let mut buf = [0u8; FRAME];
    let mut seen_list = 0usize;
    let deadline = Instant::now() + DEADLINE;
    while seen_list < total && Instant::now() < deadline {
        match read_frame(&mut l, &mut buf) {
            Ok(n) if n == FRAME => seen_list += 1,
            Ok(n) => panic!("unexpected partial read: {n}"),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
    assert_eq!(seen_list, total, "a frame acknowledged by ENET was lost");
    let _ = far_handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_wouldblock_does_not_taint_writer() {
    let (mut l, mut w, far) = enet_peer().await.expect("peer ENET");
    let total = QUEUE_CAPACITY + 40;
    let (_far_alive, far_handle) = far_producer(far, total, false);
    std::thread::sleep(Duration::from_millis(300));
    let mut round = 0usize;
    let mut written = 0usize;
    while round < 2 {
        let previous = written;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stalled = false;
        while Instant::now() < deadline {
            match w.write(&log_text(2)) {
                Ok(_) => written += 1,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    stalled = true;
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("unexpected write: {e}"),
            }
            if stalled && written > previous {
                break;
            }
        }
        assert!(stalled && written > previous);
        round += 1;
        let mut buf = [0u8; FRAME];
        let mut read = 0usize;
        while read < 8 {
            assert!(Instant::now() < deadline);
            match read_frame(&mut l, &mut buf) {
                Ok(n) if n == FRAME => read += 1,
                Ok(n) => panic!("partial read: {n}"),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("read failed: {e}"),
            }
        }
    }
    assert!(written > 0, "no write went through");
    assert_eq!(round, 2, "the writer did not recover after WouldBlock");
    println!("WOULDBLOCK written={written}");
    let _ = far_handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closes_are_deterministic() {
    let (mut l, w, mut far) = enet_peer().await.expect("peer ENET");
    drop(w);
    let mut buf = [0u8; FRAME];
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut eof = false;
    while Instant::now() < deadline {
        match read_frame(&mut l, &mut buf) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => assert_eq!(n, FRAME),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
    assert!(eof, "the reader did not see EOF after the writer dropped");
    let _ = far.send(frame_of(1)).await;

    let (_l2, mut w2, mut far2) = enet_peer().await.expect("peer ENET");
    drop(_l2);
    let _ = far2.send(frame_of(1)).await;
    let mut saw_lock = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        match w2.write(&log_text(1)) {
            Ok(_) => std::thread::sleep(Duration::from_millis(2)),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::BrokenPipe =>
            {
                saw_lock = true;
                break;
            }
            Err(e) => panic!("write failed unexpectedly: {e}"),
        }
    }
    assert!(
        saw_lock,
        "the writer never saw the queue block after the reader dropped"
    );
    drop(far2);

    let (l3, w3, far3) = enet_peer().await.expect("peer ENET");
    let t = std::thread::spawn(move || {
        let (mut l3, mut w3) = (l3, w3);
        let _ = l3.read(&mut [0u8; 8]);
        let _ = w3.write(&log_text(0));
    });
    t.join().expect("simultaneous close");
    drop(far3);
}

#[test]
fn runtime_ownership_tracks_both_ends() {
    let rt = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("proof runtime"),
    );
    let (local, far) = rt.block_on(async {
        let nonce = random_nonce().unwrap();
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = probe.local_addr().unwrap();
        drop(probe);
        let (a, b) = tokio::join!(
            udp_direct_accept(destination, 0, 0, 0, nonce),
            udp_direct_connect(destination, 0, 0, 0, nonce),
        );
        (a.expect("ENET acceptor"), b.expect("ENET initiator"))
    });
    let (l, w) = EnetAdapter::with_runtime(local, Some(Arc::clone(&rt))).split();
    assert_eq!(Arc::strong_count(&rt), 2, "the pump holds the runtime");
    drop(l);
    assert_eq!(
        Arc::strong_count(&rt),
        2,
        "the pump keeps the runtime while the writer lives"
    );
    drop(w);
    let deadline = Instant::now() + Duration::from_secs(10);
    while Arc::strong_count(&rt) > 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(Arc::strong_count(&rt), 1, "the runtime outlived the peer");
    drop(far);
    drop(rt);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_cycles_do_not_accumulate_threads() {
    let base = process_threads();
    for _ in 0..8 {
        let (l, w, far) = enet_peer().await.expect("peer ENET");
        drop(l);
        drop(w);
        drop(far);
        std::thread::sleep(Duration::from_millis(80));
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut current = process_threads();
    while current > base + 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        current = process_threads();
    }
    assert!(
        current <= base + 2,
        "threads accumulated: base={base} current={current}"
    );
    println!("CYCLES base={base} current={current}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sustained_traffic_with_pauses() {
    let (mut l, w, far) = enet_peer().await.expect("peer ENET");
    let total = 200usize;
    let writes = LiveWriter::new(w, total, Duration::from_millis(2));
    let (_far_alive, far_handle) = far_producer(far, total, false);
    let mut buf = [0u8; FRAME];
    let mut seen_list = 0usize;
    let deadline = Instant::now() + DEADLINE;
    while seen_list < total && Instant::now() < deadline {
        match read_frame(&mut l, &mut buf) {
            Ok(n) if n == FRAME => {
                seen_list += 1;
                if seen_list.is_multiple_of(11) {
                    std::thread::sleep(Duration::from_millis(4));
                }
            }
            Ok(n) => panic!("partial read: {n}"),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("read failed: {e}"),
        }
    }
    assert_eq!(seen_list, total, "sustained traffic lost frames");
    writes.release();
    let _ = far_handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enet_confirmed_arrives_whole() {
    let (mut l, _w, far) = enet_peer().await.expect("peer ENET");
    let total = 90usize;
    let accepted = Arc::new(AtomicUsize::new(0));
    let (_far_alive, far_handle) = {
        let long = Arc::new(tokio::sync::Mutex::new(far));
        let cable = Arc::clone(&long);
        let accepted = Arc::clone(&accepted);
        let hand = tokio::spawn(async move {
            for i in 0..total {
                let mut g = cable.lock().await;
                if g.send(frame_of(i as u8)).await.is_ok() {
                    accepted.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        (long, hand)
    };
    let _ = _w;
    let mut buf = [0u8; FRAME];
    let mut read = 0usize;
    let deadline = Instant::now() + DEADLINE;
    while read < total && Instant::now() < deadline {
        match read_frame(&mut l, &mut buf) {
            Ok(n) if n == FRAME => read += 1,
            Ok(n) => panic!("partial read: {n}"),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) if read < total => panic!("read failed: {e}"),
            Err(_) => break,
        }
    }
    let _ = far_handle.await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        read,
        "what ENET accepted must arrive whole"
    );
    assert_eq!(read, total, "the producer did not write everything");
}
