mod mixed_transport_support;

use anyhow::Result;
use mixed_transport_support::*;
use rustmin_vpn::datapath::PeerLinkSnapshot;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const DIR: &str = "target/test-output/enet_failure";
const RID_TCP: u64 = 970_601;
const RID_ENET: u64 = 970_602;
const RID_RELAY: u64 = 970_603;

async fn mixed_arrangement(name: &str, port: u16) -> Result<Arrangement> {
    let dir = PathBuf::from(format!("{DIR}/{name}"));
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
    let mut arrangement = Arrangement::new_with_port(&dir, &defs, port).await?;
    arrangement.start_acceptors().await?;
    let transports = arrangement.connect_all(50).await?;
    assert_eq!(transports.get(&RID_TCP).map(String::as_str), Some("tcp"));
    assert_eq!(transports.get(&RID_ENET).map(String::as_str), Some("enet"));
    assert_eq!(
        transports.get(&RID_RELAY).map(String::as_str),
        Some("relay")
    );
    arrangement
        .wait_for_peers(3, Duration::from_secs(30))
        .await?;
    for rid in [RID_TCP, RID_ENET, RID_RELAY] {
        arrangement
            .wait_for_flow(rid, Duration::from_secs(30))
            .await?;
    }
    Ok(arrangement)
}

async fn peer_state(arrangement: &mut Arrangement, rid: u64) -> Result<Option<PeerLinkSnapshot>> {
    Ok(arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == rid))
}

async fn wait_for_death_under_traffic(
    arrangement: &mut Arrangement,
    rid: u64,
    deadline: Duration,
    carry: bool,
) -> Result<(Duration, bool, bool)> {
    let start = Instant::now();
    let finish = start + deadline;
    loop {
        if carry {
            arrangement.inject_frame(rid, 0x66, 64).await?;
        }
        let view = peer_state(arrangement, rid).await?;
        let absent = view.is_none();
        let dead = view.as_ref().map(|p| p.dead).unwrap_or(false);
        if absent || dead {
            return Ok((start.elapsed(), absent, dead));
        }
        if Instant::now() > finish {
            anyhow::bail!("peer {rid} neither died nor left the plane within {deadline:?}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_alive(
    arrangement: &mut Arrangement,
    rid: u64,
    deadline: Duration,
) -> Result<Duration> {
    let start = Instant::now();
    let finish = start + deadline;
    loop {
        if let Some(p) = peer_state(arrangement, rid).await? {
            if !p.dead {
                return Ok(start.elapsed());
            }
        }
        if Instant::now() > finish {
            anyhow::bail!("peer {rid} did not become alive again within {deadline:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn inject_to(arrangement: &mut Arrangement, rid: u64, repetitions: usize) -> Result<u64> {
    let plane = arrangement.plane().await?;
    let vip = arrangement
        .links
        .iter()
        .find(|p| p.rid == rid)
        .map(|p| p.vip)
        .ok_or_else(|| anyhow::anyhow!("peer {rid} is not in the arrangement"))?;
    let vip_hub = arrangement.vip_hub;
    let mut ok = 0u64;
    for i in 0..repetitions {
        let frame = marked_frame(
            (0x61u16 + (i as u16 % 200)) as u8,
            vip_hub,
            vip,
            64,
            epoch_micros(),
        );
        if plane.from_local(&frame) == 1 {
            ok += 1;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    Ok(ok)
}

async fn verify_survivors(arrangement: &mut Arrangement, rids: &[u64], label: &str) -> Result<()> {
    let before: HashMap<u64, u64> = arrangement
        .counter_set()
        .await?
        .frames
        .into_iter()
        .filter(|(rid, _)| rids.contains(rid))
        .collect();
    for rid in rids {
        let alive = peer_state(arrangement, *rid)
            .await?
            .map(|p| !p.dead)
            .unwrap_or(false);
        assert!(alive, "label={label}: peer {rid} must stay alive");
        inject_to(arrangement, *rid, 3).await?;
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after = arrangement.counter_set().await?;
    for rid in rids {
        let delta =
            after.frames.get(rid).copied().unwrap_or(0) - before.get(rid).copied().unwrap_or(0);
        assert!(
            delta >= 3,
            "label={label}: survivor {rid} received {delta} of the 3 injected frames"
        );
    }
    Ok(())
}

#[tokio::test]
async fn enet_outage_during_mixed_traffic() -> Result<()> {
    let t0 = Instant::now();
    let mut arrangement = mixed_arrangement("loss-during-traffic", 17421).await?;
    let mut injected_count = 0u64;
    let traffic_start = Instant::now();
    while traffic_start.elapsed() < Duration::from_millis(1500) {
        for rid in [RID_TCP, RID_ENET, RID_RELAY] {
            if arrangement.inject_frame(rid, 0x61, 256).await? {
                injected_count += 1;
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    println!("ENET_FAILURE_TRAFFIC injected={injected_count}");

    let outage = arrangement.outage(RID_ENET);
    let _drop_start = Instant::now();
    outage.store(true, Ordering::SeqCst);
    let (detection, absent, dead) =
        wait_for_death_under_traffic(&mut arrangement, RID_ENET, Duration::from_secs(25), true)
            .await?;
    println!(
        "ENET_FAILURE_DETECTION rid={RID_ENET} detection={:.3}s missing={absent} dead={dead}",
        detection.as_secs_f64()
    );

    verify_survivors(&mut arrangement, &[RID_TCP, RID_RELAY], "after-loss-enet").await?;

    let occurrences = peer_state(&mut arrangement, RID_ENET).await?.is_some();
    if occurrences {
        let view = peer_state(&mut arrangement, RID_ENET)
            .await?
            .ok_or_else(|| anyhow::anyhow!("the ENET peer went away between reads"))?;
        assert!(
            view.dead,
            "the remaining enet peer must be dead, not established"
        );
    }
    println!("ENET_FAILURE_NO_FALSE_ESTABLISHED occurrences_in_plane={occurrences}");

    arrangement.restart_acceptor(RID_ENET).await?;
    let link = arrangement
        .links
        .iter()
        .find(|p| p.rid == RID_ENET)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("enet peer is not in the arrangement"))?;
    outage.store(false, Ordering::SeqCst);
    let transport = arrangement.reconnect(&link).await?;
    assert_eq!(
        transport, "enet",
        "the reconnected enet peer comes back over enet"
    );
    let alive_at = wait_alive(&mut arrangement, RID_ENET, Duration::from_secs(30)).await?;
    arrangement
        .wait_for_flow(RID_ENET, Duration::from_secs(30))
        .await?;
    let list = arrangement.links().await?;
    let log_entries = list.iter().filter(|p| p.rid == RID_ENET).count();
    assert_eq!(
        log_entries, 1,
        "the reconnect does not create a duplicate registration"
    );
    println!(
        "ENET_FAILURE_RECONNECT rid={RID_ENET} transport={transport} alive_after={:.3}s records={log_entries} result=established",
        alive_at.as_secs_f64()
    );

    verify_survivors(
        &mut arrangement,
        &[RID_TCP, RID_RELAY],
        "after-reconnect-enet",
    )
    .await?;
    isolation_control(&mut arrangement, "loss-during-traffic").await?;

    arrangement.shutdown().await;
    println!(
        "ENET_FAILURE_OK scenario=loss-under-traffic detection={:.3}s in {:.1}s",
        detection.as_secs_f64(),
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn silent_enet_peer_has_no_detection() -> Result<()> {
    let t0 = Instant::now();
    let mut arrangement = mixed_arrangement("silent", 17422).await?;
    let silence = arrangement
        .silences
        .get(&RID_ENET)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("the silence control of the ENET peer is missing"))?;
    silence.store(true, Ordering::SeqCst);
    println!("ENET_FAILURE_SILENT_ON");

    let frames_before = arrangement
        .counter_set()
        .await?
        .frames
        .get(&RID_ENET)
        .copied()
        .unwrap_or(0);
    let rx_before = arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == RID_ENET)
        .map(|p| p.rx_bytes)
        .unwrap_or(0);
    let injected_count = inject_to(&mut arrangement, RID_ENET, 200).await?;
    let mut detected = false;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(12) {
        if let Some(p) = peer_state(&mut arrangement, RID_ENET).await? {
            if p.dead {
                detected = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let frames_after = arrangement
        .counter_set()
        .await?
        .frames
        .get(&RID_ENET)
        .copied()
        .unwrap_or(0);
    let rx_after = arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == RID_ENET)
        .map(|p| p.rx_bytes)
        .unwrap_or(0);
    println!(
        "ENET_FAILURE_SILENT_OBSERVATION detected={detected} window=12s injected={injected_count} frames_delta={} rx_delta={}",
        frames_after - frames_before,
        rx_after - rx_before
    );
    assert!(
        !detected,
        "a silent enet peer (socket open, no reply) must not be declared dead: the implementation has no silence timer"
    );
    assert_eq!(
        frames_after - frames_before,
        injected_count,
        "the silent acceptor still receives the frames (the ENET layer delivers)"
    );
    assert_eq!(
        rx_after, rx_before,
        "the silent peer must not have returned the echoes: daemon rx stayed flat"
    );

    verify_survivors(&mut arrangement, &[RID_TCP, RID_RELAY], "peer-silent").await?;

    silence.store(false, Ordering::SeqCst);
    arrangement
        .wait_for_flow(RID_ENET, Duration::from_secs(30))
        .await?;
    println!("ENET_FAILURE_SILENT_RECOVERED flow_returned=true");

    let outage = arrangement.outage(RID_ENET);
    outage.store(true, Ordering::SeqCst);
    let (detection, _absent, _dead) =
        wait_for_death_under_traffic(&mut arrangement, RID_ENET, Duration::from_secs(25), true)
            .await?;
    println!(
        "ENET_FAILURE_SILENT_END detection_at_close={:.3}s",
        detection.as_secs_f64()
    );

    arrangement.shutdown().await;
    println!(
        "ENET_FAILURE_OK scenario=silence-without-close dead_by_timer=false in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn enet_outage_without_traffic() -> Result<()> {
    let t0 = Instant::now();
    let mut arrangement = mixed_arrangement("loss-without-traffic", 17423).await?;
    let outage = arrangement.outage(RID_ENET);
    outage.store(true, Ordering::SeqCst);
    let (detection, absent, dead) =
        wait_for_death_under_traffic(&mut arrangement, RID_ENET, Duration::from_secs(25), true)
            .await?;
    println!(
        "ENET_FAILURE_WITHOUT_TRAFFIC detection={:.3}s missing={absent} dead={dead}",
        detection.as_secs_f64()
    );
    assert!(
        detection.as_secs_f64() < 20.0,
        "drop detection must be fast without traffic: {detection:?}"
    );
    verify_survivors(
        &mut arrangement,
        &[RID_TCP, RID_RELAY],
        "loss-without-traffic",
    )
    .await?;
    arrangement.shutdown().await;
    println!(
        "ENET_FAILURE_OK scenario=loss-without-traffic detection={:.3}s in {:.1}s",
        detection.as_secs_f64(),
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn enet_backpressure_does_not_corrupt_neighbors() -> Result<()> {
    let t0 = Instant::now();
    let mut arrangement = mixed_arrangement("backpressure", 17424).await?;
    let before = arrangement.counter_set().await?;
    let measurements_before = arrangement.counters().await?;
    let peer_desc_before = arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == RID_ENET)
        .map(|p| p.drops)
        .unwrap_or(0);
    let plane = arrangement.plane().await?;
    let vip = arrangement.links[0].vip;
    let vip_hub = arrangement.vip_hub;
    let mut injected = 0u64;
    let mut full_queue_drops = 0u64;
    for i in 0..3000u64 {
        let frame = marked_frame(
            (0x71u16 + (i as u16 % 200)) as u8,
            vip_hub,
            vip,
            1400,
            epoch_micros(),
        );
        if plane.from_local(&frame) == 1 {
            injected += 1;
        } else {
            full_queue_drops += 1;
        }
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let after = arrangement.counter_set().await?;
    let measurements_after = arrangement.counters().await?;
    let peer_desc_after = arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == RID_ENET)
        .map(|p| p.drops)
        .unwrap_or(0);
    let snap = arrangement.snapshot_of(RID_ENET);
    println!(
        "ENET_FAILURE_BACKPRESSURE injected={injected} queue_full={full_queue_drops} accepted_frames={} delta={} dropped_plane={} remote_queue_full={} dropped_peer={}",
        after.frames.get(&RID_ENET).copied().unwrap_or(0),
        after.frames.get(&RID_ENET).copied().unwrap_or(0)
            - before.frames.get(&RID_ENET).copied().unwrap_or(0),
        measurements_after.2 - measurements_before.2,
        snap.3,
        peer_desc_after - peer_desc_before
    );
    let alive = arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == RID_ENET)
        .map(|p| !p.dead)
        .unwrap_or(false);
    assert!(alive, "the enet peer must stay alive after the pressure");

    verify_survivors(
        &mut arrangement,
        &[RID_TCP, RID_RELAY],
        "after-backpressure",
    )
    .await?;
    isolation_control(&mut arrangement, "backpressure").await?;
    arrangement.shutdown().await;
    println!(
        "ENET_FAILURE_OK scenario=backpressure in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}
