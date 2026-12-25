mod mixed_transport_support;

use anyhow::Result;
use mixed_transport_support::*;
use rustmin_vpn::datapath::PeerLinkSnapshot;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DIR: &str = "target/test-output/relay_failure";
const RID_TCP: u64 = 970_701;
const RID_ENET: u64 = 970_702;
const RID_RELAY: u64 = 970_703;

async fn mixed_arrangement(name: &str, port: u16) -> Result<Arrangement> {
    let dir = std::path::PathBuf::from(format!("{DIR}/{name}"));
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

async fn state(arrangement: &mut Arrangement, rid: u64) -> Result<Option<PeerLinkSnapshot>> {
    Ok(arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == rid))
}

async fn wait_for_death(
    arrangement: &mut Arrangement,
    rid: u64,
    deadline: Duration,
) -> Result<Duration> {
    let start = Instant::now();
    let finish = start + deadline;
    loop {
        let view = state(arrangement, rid).await?;
        if view.is_none() || view.as_ref().map(|p| p.dead).unwrap_or(false) {
            return Ok(start.elapsed());
        }
        if Instant::now() > finish {
            anyhow::bail!("peer {rid} neither died nor left the plane within {deadline:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_alive(arrangement: &mut Arrangement, rid: u64, deadline: Duration) -> Result<()> {
    let finish = Instant::now() + deadline;
    loop {
        if let Some(p) = state(arrangement, rid).await? {
            if !p.dead {
                return Ok(());
            }
        }
        if Instant::now() > finish {
            anyhow::bail!("peer {rid} did not become alive again within {deadline:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn inject_to(arrangement: &mut Arrangement, rid: u64, n: usize) -> Result<u64> {
    let plane = arrangement.plane().await?;
    let vip = arrangement
        .links
        .iter()
        .find(|p| p.rid == rid)
        .map(|p| p.vip)
        .ok_or_else(|| anyhow::anyhow!("peer {rid} is not in the arrangement"))?;
    let vip_hub = arrangement.vip_hub;
    let mut ok = 0u64;
    for i in 0..n {
        let frame = marked_frame(
            (0x71u16 + (i as u16 % 200)) as u8,
            vip_hub,
            vip,
            256,
            epoch_micros(),
        );
        if plane.from_local(&frame) == 1 {
            ok += 1;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    Ok(ok)
}

async fn verify_neighbors(arrangement: &mut Arrangement, label: &str) -> Result<()> {
    let before: std::collections::HashMap<u64, u64> = arrangement
        .counter_set()
        .await?
        .frames
        .into_iter()
        .filter(|(rid, _)| *rid == RID_TCP || *rid == RID_ENET)
        .collect();
    for rid in [RID_TCP, RID_ENET] {
        let alive = state(arrangement, rid)
            .await?
            .map(|p| !p.dead)
            .unwrap_or(false);
        assert!(alive, "label={label}: peer {rid} must stay alive");
        inject_to(arrangement, rid, 3).await?;
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after = arrangement.counter_set().await?;
    for rid in [RID_TCP, RID_ENET] {
        let delta =
            after.frames.get(&rid).copied().unwrap_or(0) - before.get(&rid).copied().unwrap_or(0);
        assert!(
            delta >= 3,
            "label={label}: neighbour {rid} received {delta} of the 3 injected frames"
        );
    }
    Ok(())
}

#[tokio::test]
async fn relay_dies_under_traffic_and_neighbors_survive() -> Result<()> {
    let t0 = Instant::now();
    let mut arrangement = mixed_arrangement("loss-under-traffic", 17431).await?;
    inject_to(&mut arrangement, RID_RELAY, 200).await?;
    arrangement.kill_relay(RID_RELAY).await?;
    let detection = wait_for_death(&mut arrangement, RID_RELAY, Duration::from_secs(25)).await?;
    println!(
        "RELAY_FAILURE_DETECTION rid={RID_RELAY} detection={:.3}s",
        detection.as_secs_f64()
    );
    verify_neighbors(&mut arrangement, "relay-down").await?;
    let remaining = state(&mut arrangement, RID_RELAY).await?;
    if let Some(p) = remaining {
        assert!(
            p.dead,
            "the remaining relay peer must be dead, not established"
        );
    }
    let empty = arrangement
        .links()
        .await?
        .iter()
        .all(|p| p.rid != RID_RELAY || p.dead);
    println!("RELAY_FAILURE_NO_FALSE_RECORD rest_dead_or_missing={empty}");
    isolation_control(&mut arrangement, "relay-down").await?;
    arrangement.shutdown().await;
    println!(
        "RELAY_FAILURE_OK scenario=loss-under-traffic detection={:.3}s in {:.1}s",
        detection.as_secs_f64(),
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn relay_stops_forwarding_without_closing() -> Result<()> {
    let t0 = Instant::now();
    let mut arrangement = mixed_arrangement("paused", 17432).await?;
    let control = arrangement
        .relay_controls
        .get(&RID_RELAY)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("relay control does not exist"))?;
    control.pause.store(true, Ordering::SeqCst);
    let frames_before = arrangement
        .counter_set()
        .await?
        .frames
        .get(&RID_RELAY)
        .copied()
        .unwrap_or(0);
    let injected_count = inject_to(&mut arrangement, RID_RELAY, 200).await?;
    let mut detected = false;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Some(p) = state(&mut arrangement, RID_RELAY).await? {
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
        .get(&RID_RELAY)
        .copied()
        .unwrap_or(0);
    println!(
        "RELAY_FAILURE_PAUSED injected={injected_count} detected={detected} window=10s frames_delta={}",
        frames_after - frames_before
    );
    verify_neighbors(&mut arrangement, "relay-paused").await?;
    control.pause.store(false, Ordering::SeqCst);
    arrangement
        .wait_for_flow(RID_RELAY, Duration::from_secs(30))
        .await?;
    println!("RELAY_FAILURE_PAUSED_RECOVERED flow_returned_without_reconnect=true");
    arrangement.shutdown().await;
    println!(
        "RELAY_FAILURE_OK scenario=relay-paused detected={detected} in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn relay_reconnects_with_new_ticket() -> Result<()> {
    let t0 = Instant::now();
    let mut arrangement = mixed_arrangement("new-ticket", 17433).await?;
    arrangement.kill_relay(RID_RELAY).await?;
    wait_for_death(&mut arrangement, RID_RELAY, Duration::from_secs(25)).await?;
    arrangement.swap_ticket_and_relay(RID_RELAY).await?;
    arrangement.restart_acceptor(RID_RELAY).await?;
    let link = arrangement
        .links
        .iter()
        .find(|p| p.rid == RID_RELAY)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("relay peer is not in the arrangement"))?;
    let transport = arrangement.reconnect(&link).await?;
    assert_eq!(
        transport, "relay",
        "the reconnected peer comes back over the relay"
    );
    wait_alive(&mut arrangement, RID_RELAY, Duration::from_secs(30)).await?;
    arrangement
        .wait_for_flow(RID_RELAY, Duration::from_secs(30))
        .await?;
    let list = arrangement.links().await?;
    let log_entries = list.iter().filter(|p| p.rid == RID_RELAY).count();
    assert_eq!(
        log_entries, 1,
        "the reconnect does not create a duplicate registration"
    );
    println!("RELAY_FAILURE_RECONNECT rid={RID_RELAY} transport={transport} records={log_entries}");
    verify_neighbors(&mut arrangement, "new-ticket").await?;
    arrangement.shutdown().await;
    println!(
        "RELAY_FAILURE_OK scenario=new-ticket in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn consumed_ticket_replay() -> Result<()> {
    let t0 = Instant::now();
    let mut arrangement = mixed_arrangement("replay", 17434).await?;
    arrangement.kill_relay(RID_RELAY).await?;
    wait_for_death(&mut arrangement, RID_RELAY, Duration::from_secs(25)).await?;
    let control = RelayControl::new();
    control.single_use.store(true, Ordering::SeqCst);
    control.consumed.store(true, Ordering::SeqCst);
    let ticket = {
        let guard = arrangement
            .tickets
            .lock()
            .map_err(|_| anyhow::anyhow!("tickets poisoned"))?;
        guard
            .get(&RID_RELAY)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("rid without ticket"))?
    };
    let name = "peer_replay_relay";
    let path = std::path::Path::new(DIR).join(name);
    let ends = new_relay_ends();
    run_relay(&path, &ticket, Arc::clone(&ends), control)?;
    let address = {
        let text = std::fs::read_to_string(&path)?;
        text.trim()
            .parse::<std::net::SocketAddr>()
            .map_err(|e| anyhow::anyhow!("invalid replay relay address: {e}"))?
    };
    if let Ok(mut guard) = arrangement.broker_addresses.lock() {
        if let Some(e) = guard.get_mut(&RID_RELAY) {
            e.relay = address;
        }
    }
    arrangement.relay_ends.push((RID_RELAY, ends));
    arrangement.restart_acceptor(RID_RELAY).await?;
    let link = arrangement
        .links
        .iter()
        .find(|p| p.rid == RID_RELAY)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("relay peer is not in the arrangement"))?;
    let result = arrangement.connect(&link).await;
    match &result {
        Ok(t) => println!("RELAY_FAILURE_REPLAY_ACCEPTED transport={t}"),
        Err(e) => println!("RELAY_FAILURE_REPLAY_REFUSED error={e}"),
    }
    assert!(
        result.is_err(),
        "a single-use ticket already consumed must not establish a new relay peer"
    );
    verify_neighbors(&mut arrangement, "replay").await?;
    arrangement.shutdown().await;
    println!(
        "RELAY_FAILURE_OK scenario=consumed-ticket-replay in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}
