mod mixed_transport_support;

use anyhow::Result;
use mixed_transport_support::*;
use rustmin_vpn::ethernet::mac_for_vip;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const DIR: &str = "target/test-output/mixed_load";
const RID_TCP: u64 = 970_101;
const RID_ENET: u64 = 970_102;
const RID_RELAY: u64 = 970_103;
const REPS: usize = 3;
const WINDOW: Duration = Duration::from_secs(2);
const SEAT: Duration = Duration::from_millis(2500);
const WARMUP: Duration = Duration::from_millis(1000);
const INJECTION_CAP: u64 = 6_000;
const INJECTION_STEP: Duration = Duration::from_millis(2);

#[derive(Clone, Copy)]
struct Profile {
    name: &'static str,
    weights: [u64; 3],
}

const PROFILES: [Profile; 4] = [
    Profile {
        name: "balanced",
        weights: [1, 1, 1],
    },
    Profile {
        name: "enet-heavy",
        weights: [1, 8, 1],
    },
    Profile {
        name: "relay-heavy",
        weights: [1, 1, 8],
    },
    Profile {
        name: "tcp-heavy",
        weights: [8, 1, 1],
    },
];

#[derive(Default)]
struct Before {
    tx: HashMap<u64, u64>,
    rx: HashMap<u64, u64>,
    desc: HashMap<u64, u64>,
    dead: HashMap<u64, bool>,
    frames: HashMap<u64, u64>,
    queue: HashMap<u64, u64>,
    plane: (u64, u64, u64),
    cpu: u64,
}

struct Injection {
    per_rid: HashMap<u64, u64>,
    full_queue_drops: u64,
}

async fn snapshot(arrangement: &mut Arrangement) -> Result<Before> {
    let mut a = Before {
        cpu: cpu_jiffies(),
        plane: arrangement.counters().await?,
        ..Before::default()
    };
    for p in arrangement.links().await? {
        a.tx.insert(p.rid, p.tx_bytes);
        a.rx.insert(p.rid, p.rx_bytes);
        a.desc.insert(p.rid, p.drops);
        a.dead.insert(p.rid, p.dead);
    }
    for link in &arrangement.links {
        let (frames, _bytes, _hash, queue) = arrangement.snapshot_of(link.rid);
        a.frames.insert(link.rid, frames);
        a.queue.insert(link.rid, queue);
    }
    Ok(a)
}

async fn inject(
    arrangement: &mut Arrangement,
    weights: &[u64],
    size: usize,
    window: Duration,
    cap: u64,
) -> Result<Injection> {
    let plane = arrangement.plane().await?;
    let links = arrangement.links.clone();
    let mut seq: Vec<usize> = Vec::new();
    let max = *weights.iter().max().unwrap_or(&1);
    for step in 0..max {
        for (i, w) in weights.iter().enumerate() {
            if *w > step {
                seq.push(i);
            }
        }
    }
    let mut tally = vec![0u64; links.len()];
    let mut full_queue_drops = 0u64;
    let start = Instant::now();
    let mut i = 0usize;
    while start.elapsed() < window {
        for &idx in &seq {
            if tally[idx] >= cap {
                continue;
            }
            let link = &links[idx];
            let frame = marked_frame(
                (i % 251) as u8,
                arrangement.vip_hub,
                link.vip,
                size,
                epoch_micros(),
            );
            match plane.from_local(&frame) {
                1 => {
                    tally[idx] += 1;
                    let body_bytes = if frame.len() > MARK_OFFSET + 8 {
                        &frame[MARK_OFFSET + 8..]
                    } else {
                        &frame[..]
                    };
                    if let Ok(mut g) = arrangement.hash_hub.lock() {
                        let state = g.entry(link.rid).or_insert(0);
                        *state = fnv1a(*state, body_bytes);
                    }
                }
                0 => full_queue_drops += 1,
                _ => {}
            }
            i += 1;
        }
        tokio::time::sleep(INJECTION_STEP).await;
    }
    let per_rid: HashMap<u64, u64> = links
        .iter()
        .enumerate()
        .map(|(i, p)| (p.rid, tally[i]))
        .collect();
    Ok(Injection {
        per_rid,
        full_queue_drops,
    })
}

async fn measure_background_invalid(arrangement: &mut Arrangement) -> Result<u64> {
    let before = arrangement.counters().await?;
    let rids: Vec<u64> = arrangement.links.iter().map(|p| p.rid).collect();
    for i in 0..100u64 {
        for rid in &rids {
            arrangement
                .inject_frame(*rid, 0x91 + (i % 200) as u8, 256)
                .await?;
        }
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let after = arrangement.counters().await?;
    Ok(after.1 - before.1)
}

async fn env(dir: &std::path::Path) -> Result<()> {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let text = format!(
        "kernel={} host={} assumed_user_hz=100 directory={} injection_limit_per_peer_and_window={} window={:?} settle={:?} reps={} warmup={:?}\n",
        kernel.trim(),
        host.trim(),
        DIR,
        INJECTION_CAP,
        WINDOW,
        SEAT,
        REPS,
        WARMUP
    );
    write_frame(dir, "environment.txt", &text)
}

fn append(dir: &std::path::Path, name: &str, line: &str) -> Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(device(dir, name))?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

#[tokio::test]
async fn mixed_load_four_profiles() -> Result<()> {
    let t0 = Instant::now();
    let dir = PathBuf::from(DIR);
    let defs = vec![
        PeerDef {
            rid: RID_TCP,
            mode: Mode::Tcp,
        },
        PeerDef {
            rid: RID_ENET,
            mode: Mode::Enet,
        },
        PeerDef {
            rid: RID_RELAY,
            mode: Mode::Relay,
        },
    ];
    let mut arrangement = Arrangement::new(&dir, &defs).await?;
    arrangement.start_acceptors().await?;
    let transports = arrangement.connect_all(50).await?;
    env(&dir).await?;

    let mut layout = String::new();
    for link in &arrangement.links {
        layout.push_str(&format!(
            "rid={} mode={} vip={:?} transport={}\n",
            link.rid,
            link.mode.as_str(),
            link.vip,
            transports
                .get(&link.rid)
                .cloned()
                .unwrap_or_else(|| "WITHOUT-TRANSPORT".to_string())
        ));
    }
    write_frame(&dir, "topology.txt", &layout)?;
    println!("TOPOLOGY\n{layout}");

    assert_eq!(
        transports.get(&RID_TCP).map(String::as_str),
        Some("tcp"),
        "the TCP peer should have won the direct path"
    );
    assert_eq!(
        transports.get(&RID_ENET).map(String::as_str),
        Some("enet"),
        "the ENET peer should have won the UDP/ENET path"
    );
    assert_eq!(
        transports.get(&RID_RELAY).map(String::as_str),
        Some("relay"),
        "the relay peer had to win the relay"
    );

    arrangement
        .wait_for_peers(3, Duration::from_secs(20))
        .await?;
    let verification: Vec<(u64, [u8; 4])> =
        arrangement.links.iter().map(|p| (p.rid, p.vip)).collect();
    for (rid, vip) in verification {
        let seen = arrangement
            .wait_for_peer(rid, Duration::from_secs(10))
            .await?;
        assert_eq!(
            seen.vip, vip,
            "the VIP of peer {rid} is the one of the roster"
        );
        assert_eq!(
            seen.peer_mac,
            mac_for_vip(vip),
            "the MAC of peer {rid} is the one of the VIP announced in the handshake"
        );
        assert!(!seen.dead, "peer {rid} must be alive");
        arrangement
            .wait_for_flow(rid, Duration::from_secs(30))
            .await?;
    }
    println!("THREE_PEERS_ESTABLISHED");

    append(
        &dir,
        "summary.csv",
        "profile,size,rep,rid,mode,injected,received,loss,tx_bytes,rx_bytes,dropped_peer,remote_queue_full,plane_dispatches,invalid,invalid_limit,mbps_tx,mbps_rx,fps,p50_us,p95_us,p99_us,max_us,samples,cpu_pct,rss_kb,dead\n",
    )?;
    append(
        &dir,
        "integrity.csv",
        "profile,size,rep,rid,injected,received,loss,hash_hub,hash_acceptor,hashes_equal\n",
    )?;

    let invalid_cap = measure_background_invalid(&mut arrangement).await?;
    let dispatch_cap = calibrate_kernel_dispatch(&mut arrangement).await? + 2;
    write_frame(
        &dir,
        "invalid_background.txt",
        &format!("invalid_limit_per_window={invalid_cap}\n"),
    )?;
    println!("BACKGROUND_INVALID limit={invalid_cap}");

    for profile in PROFILES {
        let weights = profile.weights;
        let _ = inject(&mut arrangement, &weights, 256, WARMUP, INJECTION_CAP).await?;
        tokio::time::sleep(SEAT).await;
        println!(
            "WARMUP profile={} size=256 limit={INJECTION_CAP}",
            profile.name
        );

        for size in PAYLOAD_SIZES {
            for rep in 0..REPS {
                let before = snapshot(&mut arrangement).await?;
                let t_start = Instant::now();
                let injected_count =
                    inject(&mut arrangement, &weights, size, WINDOW, INJECTION_CAP).await?;
                tokio::time::sleep(SEAT).await;
                let interval = t_start.elapsed().as_secs_f64();
                let after = snapshot(&mut arrangement).await?;

                let cpu_pct =
                    (after.cpu.saturating_sub(before.cpu) as f64 / 100.0) / interval * 100.0;
                let rss = rss_kb();
                let dispatches = after.plane.0 - before.plane.0;
                let invalid = after.plane.1 - before.plane.1;
                let plane_desc = after.plane.2 - before.plane.2;
                assert!(
                    invalid <= invalid_cap + 2,
                    "profile={} size={size} rep={rep}: {invalid} invalid frames on ingress, above the kernel background ({invalid_cap})",
                    profile.name
                );
                let injected_total = injected_count.per_rid.values().sum::<u64>();
                assert!(
                    dispatches >= injected_total,
                    "profile={} size={size} rep={rep}: the plane dispatched {dispatches} for {injected_total} injected",
                    profile.name
                );
                assert!(
                    dispatches <= injected_total + dispatch_cap,
                    "profile={} size={size} rep={rep}: the plane dispatched {dispatches} frames for {injected_total} injected (kernel cap {dispatch_cap})",
                    profile.name
                );
                assert_eq!(
                    plane_desc, injected_count.full_queue_drops,
                    "profile={} size={size} rep={rep}: plane drops differ from the observed full-queue drops",
                    profile.name
               );

                let mut injected_sum = 0u64;
                for link in &arrangement.links {
                    let rid = link.rid;
                    let injected = injected_count.per_rid.get(&rid).copied().unwrap_or(0);
                    let received = after.frames.get(&rid).copied().unwrap_or(0)
                        - before.frames.get(&rid).copied().unwrap_or(0);
                    let loss = injected.saturating_sub(received);
                    let tx = after.tx.get(&rid).copied().unwrap_or(0)
                        - before.tx.get(&rid).copied().unwrap_or(0);
                    let rx = after.rx.get(&rid).copied().unwrap_or(0)
                        - before.rx.get(&rid).copied().unwrap_or(0);
                    let desc = after.desc.get(&rid).copied().unwrap_or(0)
                        - before.desc.get(&rid).copied().unwrap_or(0);
                    let queue = after.queue.get(&rid).copied().unwrap_or(0)
                        - before.queue.get(&rid).copied().unwrap_or(0);
                    let dead = after.dead.get(&rid).copied().unwrap_or(true);
                    let acceptor_hash = plane_hash_after(&arrangement, rid);
                    let hash_hub = arrangement.hub_hash_of(rid);
                    let equal = hash_hub == acceptor_hash;

                    assert!(
                        !dead,
                        "profile={} size={size} rep={rep}: peer {rid} died under load",
                        profile.name
                    );
                    assert_eq!(
                        loss, 0,
                        "profile={} size={size} rep={rep}: peer {rid} lost {loss} of {injected} frames after the settle time",
                        profile.name
                    );
                    assert!(
                        equal,
                        "profile={} size={size} rep={rep}: peer {rid} integrity: hub hash {hash_hub:x} != acceptor hash {acceptor_hash:x}",
                        profile.name
                    );

                    let samples = arrangement.drain_samples(rid);
                    let r = summarize(&samples);
                    let mbps_tx = tx as f64 * 8.0 / interval / 1e6;
                    let mbps_rx = rx as f64 * 8.0 / interval / 1e6;
                    let fps = received as f64 / interval;
                    let (p50, p95, p99, max, n, mean) = (r.p50, r.p95, r.p99, r.max, r.n, r.mean);
                    let cap = invalid_cap;
                    append(
                        &dir,
                        "summary.csv",
                        &format!(
                            "{},{size},{rep},{rid},{},{injected},{received},{loss},{tx},{rx},{desc},{queue},{dispatches},{invalid},{cap},{mbps_tx:.3},{mbps_rx:.3},{fps:.1},{p50},{p95},{p99},{max},{n},{cpu_pct:.1},{rss},{dead}\n",
                            profile.name,
                            link.mode.as_str(),
                        ),
                    )?;
                    append(
                        &dir,
                        "integrity.csv",
                        &format!(
                            "{},{size},{rep},{rid},{injected},{received},{loss},{hash_hub:x},{acceptor_hash:x},{equal}\n",
                            profile.name
                        ),
                    )?;
                    let lat_file =
                        format!("samples/lat_{}_{size}_rep{rep}_{rid}.csv", profile.name);
                    let mut body_bytes = String::new();
                    for a in &samples {
                        body_bytes.push_str(&format!("{a}\n"));
                    }
                    if !body_bytes.is_empty() {
                        std::fs::create_dir_all(device(&dir, "samples"))?;
                        append(&dir, &lat_file, &body_bytes)?;
                    }
                    injected_sum += injected;
                    println!(
                        "WINDOW profile={} size={size} rep={rep} rid={rid} mode={} inj={injected} rx={received} tx={tx} mbps_tx={mbps_tx:.2} fps={fps:.0} p50={p50} p95={p95} p99={p99} mean={mean} n={n} dropped={desc} queue={queue} cpu={cpu_pct:.0}% rss={rss}kB",
                        profile.name,
                        link.mode.as_str()
                    );
                }
                println!(
                    "WINDOW_TOTAL profile={} size={size} rep={rep} injected={injected_sum} dispatches={dispatches} dropped_plane={plane_desc} interval={interval:.3}s",
                    profile.name
                );
            }
        }

        isolation_control(&mut arrangement, profile.name).await?;
        broadcast_control(&mut arrangement, profile.name).await?;
    }

    let dead_final: Vec<u64> = arrangement
        .links()
        .await?
        .into_iter()
        .filter(|p| p.dead)
        .map(|p| p.rid)
        .collect();
    assert!(
        dead_final.is_empty(),
        "no dead peer at the end: {dead_final:?}"
    );

    arrangement.shutdown().await;
    println!(
        "MIXED_LOAD_OK profiles=4 sizes=5 reps={REPS} in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

fn plane_hash_after(arrangement: &Arrangement, rid: u64) -> u64 {
    arrangement
        .snapshots
        .get(&rid)
        .map(|r| r.hash.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(0)
}
