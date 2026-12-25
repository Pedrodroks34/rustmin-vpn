use anyhow::Result;
use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::relay::tcp::{relay_connect_raw, PairingResponse, Ticket, TICKET_LEN};
use rustmin_vpn::transport::PeerTransport;
use std::io::{Read, Write};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RID_A: u64 = 32_100_001;
const RID_B: u64 = 32_100_002;
const VIP_A: [u8; 4] = [26, 32, 1, 1];
const VIP_B: [u8; 4] = [26, 32, 1, 2];
const SECRET: &[u8] = b"secret-benchmark";

fn args(rid_a: u64, rid_b: u64) -> (PeerLinkParams, PeerLinkParams) {
    (
        PeerLinkParams {
            own_rid: rid_a,
            peer_rid: rid_b,
            own_vip: VIP_A,
            peer_vip: VIP_B,
            secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
        },
        PeerLinkParams {
            own_rid: rid_b,
            peer_rid: rid_a,
            own_vip: VIP_B,
            peer_vip: VIP_A,
            secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
        },
    )
}

fn payload(size: usize, seq: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(size);
    v.extend_from_slice(&seq.to_le_bytes());
    v.resize(size, 0x5a);
    v
}

#[derive(Debug, Clone)]
struct Measurement {
    transport: &'static str,
    size: usize,
    repetition: usize,
    seconds: f64,
    frames: u64,
    bytes: u64,
    mbps: f64,
    fps: f64,
    latency_p50_ms: f64,
    latency_p95_ms: f64,
    latency_p99_ms: f64,
    loss: f64,
    setup_ms: f64,
    cleanup_ms: f64,
}

fn percentile(mut v: Vec<f64>, p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if v.is_empty() {
        return 0.0;
    }
    let i = ((p * (v.len() - 1) as f64).round() as usize).min(v.len() - 1);
    v[i]
}

fn kernel_info() -> String {
    std::fs::read_to_string("/proc/version")
        .unwrap_or_else(|_| "unknown".to_string())
        .trim()
        .to_string()
}

fn cpu_info() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("model name"))
        .unwrap_or("model_name=unknown")
        .to_string()
}

fn memory_kb() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("MemTotal:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

async fn measure_tcp(size: usize, repetition: usize) -> Result<Measurement> {
    let setup0 = Instant::now();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?;

    let (a_args, b_args) = args(RID_A, RID_B);
    let opener = tokio::spawn(async move {
        let stream = tokio::net::TcpStream::connect(port).await?;
        let std = stream.into_std()?;
        let (r, w) = split_tcp(std)?;
        PeerLink::open(r, w, a_args).await
    });
    let (stream, _) = listener.accept().await?;
    let std = stream.into_std()?;
    let (r, w) = split_tcp(std)?;
    let accepted = PeerLink::accept(r, w, b_args).await?;
    let mut send = opener.await??;
    let mut arrival = accepted;
    let setup_ms = setup0.elapsed().as_secs_f64() * 1000.0;

    let mut latencies = Vec::new();
    for _ in 0..5 {
        let frame = payload(size, 1);
        let t = Instant::now();
        if !send.enqueue(frame.clone()) {
            anyhow::bail!("TCP: the queue refused the frame")
        }
        let came = tokio::time::timeout(Duration::from_secs(5), arrival.receive_frame()).await?;
        let came = came.ok_or_else(|| anyhow::anyhow!("TCP: the peer closed"))?;
        if came != frame {
            anyhow::bail!("TCP: byte integrity failed")
        }
        latencies.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    let received_list = Arc::new(AtomicU64::new(0));
    let reception = {
        let received_list = Arc::clone(&received_list);
        let mut arrival = arrival;
        tokio::spawn(async move {
            let finish = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < finish {
                match tokio::time::timeout(Duration::from_millis(100), arrival.receive_frame())
                    .await
                {
                    Ok(Some(frame)) => {
                        received_list.fetch_add(frame.len() as u64, Ordering::SeqCst);
                    }
                    _ => continue,
                }
            }
        })
    };

    let start = Instant::now();
    let finish = start + Duration::from_secs(2);
    let mut frames = 0u64;
    while Instant::now() < finish {
        let frame = payload(size, frames);
        if send.enqueue(frame) {
            frames += 1;
        }
        tokio::task::yield_now().await;
    }
    let seconds = start.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let received_bytes = received_list.load(Ordering::SeqCst);
    let _ = reception.await;

    let cleanup0 = Instant::now();
    send.shutdown();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let cleanup_ms = cleanup0.elapsed().as_secs_f64() * 1000.0;

    Ok(Measurement {
        transport: "tcp",
        size,
        repetition,
        seconds,
        frames,
        bytes: received_bytes,
        mbps: (received_bytes * 8) as f64 / seconds / 1e6,
        fps: if size == 0 {
            0.0
        } else {
            received_bytes as f64 / size as f64 / seconds
        },
        latency_p50_ms: percentile(latencies.clone(), 0.50),
        latency_p95_ms: percentile(latencies.clone(), 0.95),
        latency_p99_ms: percentile(latencies, 0.99),
        loss: if frames == 0 {
            0.0
        } else {
            (frames.saturating_sub(received_bytes / size as u64)) as f64 / frames as f64
        },
        setup_ms,
        cleanup_ms,
    })
}

async fn measure_enet(size: usize, repetition: usize) -> Result<Option<Measurement>> {
    if size > 1400 {
        return Ok(None);
    }
    let setup0 = Instant::now();
    let nonce = random_nonce()?;
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let addr = probe.local_addr()?;
    drop(probe);

    let (a, b) = tokio::join!(
        udp_direct_accept(addr, 0, 0, 0, nonce),
        udp_direct_connect(addr, 0, 0, 0, nonce),
    );
    let mut send = a?;
    let mut arrival = b?;
    let setup_ms = setup0.elapsed().as_secs_f64() * 1000.0;

    let mut latencies = Vec::new();
    for _ in 0..5 {
        let frame = payload(size, 1);
        let t = Instant::now();
        send.send(frame.clone()).await?;
        let came = arrival.receive().await?;
        if came.payload != frame {
            anyhow::bail!("ENET: byte integrity failed")
        }
        latencies.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    let received_list = Arc::new(AtomicU64::new(0));
    let reception = {
        let received_list = Arc::clone(&received_list);
        let mut arrival = arrival;
        tokio::spawn(async move {
            let finish = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < finish {
                match tokio::time::timeout(Duration::from_millis(100), arrival.receive()).await {
                    Ok(Ok(p)) => {
                        received_list.fetch_add(p.payload.len() as u64, Ordering::SeqCst);
                    }
                    _ => continue,
                }
            }
        })
    };

    let start = Instant::now();
    let finish = start + Duration::from_secs(2);
    let mut frames = 0u64;
    while Instant::now() < finish {
        let frame = payload(size, frames);
        if send.send(frame).await.is_ok() {
            frames += 1;
        }
        tokio::task::yield_now().await;
    }
    let seconds = start.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let received_bytes = received_list.load(Ordering::SeqCst);
    let _ = reception.await;

    let cleanup0 = Instant::now();
    let _ = send.close().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let cleanup_ms = cleanup0.elapsed().as_secs_f64() * 1000.0;

    Ok(Some(Measurement {
        transport: "enet",
        size,
        repetition,
        seconds,
        frames,
        bytes: received_bytes,
        mbps: (received_bytes * 8) as f64 / seconds / 1e6,
        fps: if size == 0 {
            0.0
        } else {
            received_bytes as f64 / size as f64 / seconds
        },
        latency_p50_ms: percentile(latencies.clone(), 0.50),
        latency_p95_ms: percentile(latencies.clone(), 0.95),
        latency_p99_ms: percentile(latencies, 0.99),
        loss: if frames == 0 {
            0.0
        } else {
            (frames.saturating_sub(received_bytes / size as u64)) as f64 / frames as f64
        },
        setup_ms,
        cleanup_ms,
    }))
}

fn read_framed(s: &mut std::net::TcpStream) -> Vec<u8> {
    let mut head = [0u8; 4];
    s.read_exact(&mut head).expect("relay header");
    let n = u32::from_be_bytes(head) as usize;
    let mut body_bytes = vec![0u8; n];
    s.read_exact(&mut body_bytes).expect("relay body");
    body_bytes
}

fn write_framed(s: &mut std::net::TcpStream, body_bytes: &[u8]) {
    s.write_all(&(body_bytes.len() as u32).to_be_bytes())
        .expect("relay header");
    s.write_all(body_bytes).expect("relay body");
}

async fn measure_relay(size: usize, repetition: usize) -> Result<Measurement> {
    let setup0 = Instant::now();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?.to_string();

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

    let ticket = Ticket::try_from_bytes(&[0x5a; TICKET_LEN])?;
    let (x, y) = tokio::join!(
        relay_connect_raw(&address, &ticket, Duration::from_secs(10)),
        relay_connect_raw(&address, &ticket, Duration::from_secs(10)),
    );
    let (ra, wa) = x?;
    let (rb, wb) = y?;
    let (a_args, b_args) = args(RID_A, RID_B);
    let opener = tokio::spawn(async move { PeerLink::open(ra, wa, a_args).await });
    let responder = tokio::spawn(async move { PeerLink::accept(rb, wb, b_args).await });
    let mut send = opener.await??;
    let mut arrival = responder.await??;
    let setup_ms = setup0.elapsed().as_secs_f64() * 1000.0;

    let mut latencies = Vec::new();
    for _ in 0..5 {
        let frame = payload(size, 1);
        let t = Instant::now();
        if !send.enqueue(frame.clone()) {
            anyhow::bail!("relay: the queue refused")
        }
        let came = tokio::time::timeout(Duration::from_secs(5), arrival.receive_frame()).await?;
        let came = came.ok_or_else(|| anyhow::anyhow!("relay: the peer closed"))?;
        if came != frame {
            anyhow::bail!("relay: byte integrity failed")
        }
        latencies.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    let received_list = Arc::new(AtomicU64::new(0));
    let reception = {
        let received_list = Arc::clone(&received_list);
        let mut arrival = arrival;
        tokio::spawn(async move {
            let finish = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < finish {
                match tokio::time::timeout(Duration::from_millis(100), arrival.receive_frame())
                    .await
                {
                    Ok(Some(frame)) => {
                        received_list.fetch_add(frame.len() as u64, Ordering::SeqCst);
                    }
                    _ => continue,
                }
            }
        })
    };

    let start = Instant::now();
    let finish = start + Duration::from_secs(2);
    let mut frames = 0u64;
    while Instant::now() < finish {
        let frame = payload(size, frames);
        if send.enqueue(frame) {
            frames += 1;
        }
        tokio::task::yield_now().await;
    }
    let seconds = start.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let received_bytes = received_list.load(Ordering::SeqCst);
    let _ = reception.await;

    let cleanup0 = Instant::now();
    send.shutdown();
    relay.abort();
    let cleanup_ms = cleanup0.elapsed().as_secs_f64() * 1000.0;

    Ok(Measurement {
        transport: "relay",
        size,
        repetition,
        seconds,
        frames,
        bytes: received_bytes,
        mbps: (received_bytes * 8) as f64 / seconds / 1e6,
        fps: if size == 0 {
            0.0
        } else {
            received_bytes as f64 / size as f64 / seconds
        },
        latency_p50_ms: percentile(latencies.clone(), 0.50),
        latency_p95_ms: percentile(latencies.clone(), 0.95),
        latency_p99_ms: percentile(latencies, 0.99),
        loss: if frames == 0 {
            0.0
        } else {
            (frames.saturating_sub(received_bytes / size as u64)) as f64 / frames as f64
        },
        setup_ms,
        cleanup_ms,
    })
}

fn print(m: &Measurement) {
    println!(
        "BENCH transport={} size={} repetition={} seconds={:.6} frames={} bytes={} mbps={:.3} fps={:.3} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} loss={:.6} setup_ms={:.3} cleanup_ms={:.3}",
        m.transport,
        m.size,
        m.repetition,
        m.seconds,
        m.frames,
        m.bytes,
        m.mbps,
        m.fps,
        m.latency_p50_ms,
        m.latency_p95_ms,
        m.latency_p99_ms,
        m.loss,
        m.setup_ms,
        m.cleanup_ms,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn benchmark_loopback_transports() -> Result<()> {
    println!(
        "BENCH_ENV kernel={} cpu={} mem_kb={}",
        kernel_info(),
        cpu_info(),
        memory_kb()
    );
    let run = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    println!(
        "BENCH_ENV unix_s={} rust_profile=debug loopback=127.0.0.1 payload_pattern=seq_le+0x5a",
        run
    );

    let sizes = [64usize, 256, 512, 1200, 1400, 1500];
    let repetitions = 3usize;
    let mut count = 0usize;

    for transport in ["tcp", "enet", "relay"] {
        for &size in &sizes {
            for repetition in 1..=repetitions {
                if transport == "enet" && size > 1400 {
                    println!(
                        "BENCH_UNSUPPORTED transport=enet size={} repetition={} reason=ENET_MTU_1400",
                        size,
                        repetition
                    );
                    continue;
                }
                let measurement = match transport {
                    "tcp" => Some(measure_tcp(size, repetition).await?),
                    "enet" => measure_enet(size, repetition).await?,
                    "relay" => Some(measure_relay(size, repetition).await?),
                    _ => None,
                };
                if let Some(m) = measurement {
                    count += 1;
                    print(&m);
                }
            }
        }
    }

    println!("BENCH_OK measured={} repetitions=3 payloads=6", count);
    Ok(())
}
