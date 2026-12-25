mod mixed_transport_support;

use anyhow::Result;
use mixed_transport_support::*;
use rustmin_vpn::datapath::PeerLinkSnapshot;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DIR: &str = "target/test-output/broker_recovery";
const RID_TCP: u64 = 970_901;
const RID_ENET: u64 = 970_902;
const RID_RELAY: u64 = 970_903;
const RID_NEW: u64 = 970_904;
const RID_NEW2: u64 = 970_905;

async fn state(arrangement: &mut Arrangement, rid: u64) -> Result<Option<PeerLinkSnapshot>> {
    Ok(arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == rid))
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
            anyhow::bail!("peer {rid} did not become alive within {deadline:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_death(arrangement: &mut Arrangement, rid: u64, deadline: Duration) -> Result<()> {
    let finish = Instant::now() + deadline;
    let mut back = 0;
    loop {
        let view = state(arrangement, rid).await?;
        if view.is_none() || view.as_ref().map(|p| p.dead).unwrap_or(false) {
            return Ok(());
        }
        back += 1;
        if back % 10 == 1 {
            println!(
                "BROKER_WAIT_FOR_DEATH rid={rid} back={back} view={:?}",
                view.map(|p| (p.tx_bytes, p.rx_bytes, p.dead))
            );
        }
        if Instant::now() > finish {
            anyhow::bail!("peer {rid} did not die within {deadline:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_purge(arrangement: &mut Arrangement, rid: u64) -> Result<()> {
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let purged = arrangement.links().await?.iter().all(|p| p.rid != rid);
    println!("BROKER_DEAD_PEER_PURGE rid={rid} purged_from_plane={purged}");
    assert!(
        purged,
        "the janitor should have removed the dead peer from the plane"
    );
    Ok(())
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
            (0x81u16 + (i as u16 % 200)) as u8,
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

async fn verify_deliveries(arrangement: &mut Arrangement, rids: &[u64], label: &str) -> Result<()> {
    let before: std::collections::HashMap<u64, u64> = arrangement
        .counter_set()
        .await?
        .frames
        .into_iter()
        .filter(|(rid, _)| rids.contains(rid))
        .collect();
    for rid in rids {
        inject_to(arrangement, *rid, 3).await?;
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after = arrangement.counter_set().await?;
    for rid in rids {
        let delta =
            after.frames.get(rid).copied().unwrap_or(0) - before.get(rid).copied().unwrap_or(0);
        assert!(
            delta >= 3,
            "label={label}: peer {rid} received {delta} of the 3 injected frames"
        );
    }
    Ok(())
}

#[tokio::test]
async fn control_loss_does_not_drop_data_plane() -> Result<()> {
    let t0 = Instant::now();
    let dir = std::path::PathBuf::from(format!("{DIR}/control-loss"));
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
    let mut arrangement = Arrangement::new_with_port(&dir, &defs, 17451).await?;
    arrangement.start_acceptors().await?;
    let transports = arrangement.connect_all(50).await?;
    assert_eq!(transports.len(), 3, "all three peers should have connected");
    arrangement
        .wait_for_peers(3, Duration::from_secs(30))
        .await?;
    for rid in [RID_TCP, RID_ENET, RID_RELAY] {
        arrangement
            .wait_for_flow(rid, Duration::from_secs(30))
            .await?;
    }
    println!("BROKER_BASELINE_THREE_PEERS");

    arrangement.kill_broker().await?;
    let alive = [RID_TCP, RID_ENET, RID_RELAY];
    for rid in alive {
        let p = state(&mut arrangement, rid).await?.ok_or_else(|| {
            anyhow::anyhow!("peer {rid} left the plane while the broker was down")
        })?;
        assert!(!p.dead, "peer {rid} must not die while the broker is down");
    }
    verify_deliveries(&mut arrangement, &alive, "broker-down").await?;
    println!("BROKER_CONTROL_LOSS data_plane_survived=true");

    let new_peer = PeerDef {
        rid: RID_NEW,
        mode: Mode::Tcp,
    };
    let _ = new_peer;
    let new_port = 46000 + (RID_NEW % 200) as u16;
    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let new_tcp = probe.local_addr()?;
    drop(probe);
    let _ = new_port;
    arrangement.links.push(Peer {
        rid: RID_NEW,
        mode: Mode::Tcp,
        cid: CID_BASE.wrapping_add(RID_NEW),
        nonce: 0x3300u16.wrapping_add(RID_NEW as u16),
        ticket: Vec::new(),
        tcp: new_tcp,
        udp: new_tcp,
        relay: new_tcp,
        vip: [0, 0, 0, 0],
    });
    arrangement.links.push(Peer {
        rid: RID_NEW2,
        mode: Mode::Tcp,
        cid: CID_BASE.wrapping_add(RID_NEW2),
        nonce: 0x3300u16.wrapping_add(RID_NEW2 as u16),
        ticket: Vec::new(),
        tcp: new_tcp,
        udp: new_tcp,
        relay: new_tcp,
        vip: [0, 0, 0, 0],
    });
    let vips = vips_do_daemon(arrangement.vip_hub, arrangement.links.len());
    for (i, p) in arrangement.links.iter_mut().enumerate() {
        p.vip = vips[i];
    }
    for rid in [RID_NEW, RID_NEW2] {
        if let Ok(mut guard) = arrangement.broker_addresses.lock() {
            guard.insert(
                rid,
                PeerAddresses {
                    tcp: new_tcp,
                    udp: new_tcp,
                    relay: new_tcp,
                },
            );
        }
        if let Ok(mut guard) = arrangement.tickets.lock() {
            guard.insert(rid, Vec::new());
        }
        arrangement.modes.insert(rid, Mode::Tcp);
        arrangement
            .drops
            .insert(rid, Arc::new(std::sync::atomic::AtomicBool::new(false)));
        arrangement.samples.insert(rid, new_samples());
        arrangement.snapshots.insert(rid, new_snapshot());
    }

    let failed_peer = arrangement
        .links
        .iter()
        .find(|p| p.rid == RID_NEW)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("new peer missing"))?;
    let failure = arrangement.connect(&failed_peer).await;
    assert!(
        failure.is_err(),
        "without a broker, a new offer must fail: {failure:?}"
    );
    println!(
        "BROKER_OFFER_WITHOUT_CONTROL failed=true error={}",
        failure.err().map(|e| e.to_string()).unwrap_or_default()
    );

    arrangement.restart_broker().await?;
    arrangement.restart_acceptor(RID_NEW2).await?;
    let new_peer = arrangement
        .links
        .iter()
        .find(|p| p.rid == RID_NEW2)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("new peer missing"))?;
    let transport = arrangement.connect(&new_peer).await?;
    assert_eq!(transport, "tcp", "the new peer joins over the direct path");
    wait_alive(&mut arrangement, RID_NEW2, Duration::from_secs(30)).await?;
    arrangement
        .wait_for_flow(RID_NEW2, Duration::from_secs(30))
        .await?;
    let list = arrangement.links().await?;
    let alive_count = list.iter().filter(|p| !p.dead).count();
    assert_eq!(
        alive_count, 4,
        "the three old peers and the new one must be alive: {alive_count}"
    );
    for rid in [RID_TCP, RID_ENET, RID_RELAY] {
        let p = state(&mut arrangement, rid)
            .await?
            .ok_or_else(|| anyhow::anyhow!("peer {rid} disappeared after the restart"))?;
        assert!(!p.dead, "peer {rid} must not die with the broker restart");
    }
    let old = state(&mut arrangement, RID_NEW2).await?;
    assert!(old.is_some(), "the new peer must be registered");
    println!("BROKER_RECOVERY new_peer_connected=true alive={alive_count}");

    verify_deliveries(&mut arrangement, &alive, "broker-restarted").await?;
    isolation_control(&mut arrangement, "broker-restarted").await?;
    arrangement.shutdown().await;
    println!(
        "BROKER_OK scenario=control-loss in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn peer_dropped_on_failure_reconnects_after_restart() -> Result<()> {
    let t0 = Instant::now();
    let dir = std::path::PathBuf::from(format!("{DIR}/reconnect-after-failure"));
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
    let mut arrangement = Arrangement::new_with_port(&dir, &defs, 17452).await?;
    arrangement.start_acceptors().await?;
    let _ = arrangement.connect_all(50).await?;
    arrangement
        .wait_for_peers(3, Duration::from_secs(30))
        .await?;
    for rid in [RID_TCP, RID_ENET, RID_RELAY] {
        arrangement
            .wait_for_flow(rid, Duration::from_secs(30))
            .await?;
    }

    arrangement.kill_broker().await?;
    let outage = arrangement.outage(RID_TCP);
    outage.store(true, Ordering::SeqCst);
    wait_for_death(&mut arrangement, RID_TCP, Duration::from_secs(25)).await?;
    for rid in [RID_ENET, RID_RELAY] {
        let p = state(&mut arrangement, rid)
            .await?
            .ok_or_else(|| anyhow::anyhow!("peer {rid} is gone"))?;
        assert!(!p.dead, "peer {rid} survived the joint failure");
    }
    println!("BROKER_JOINT_FAILURE tcp_dead=true enet_relay_alive=true");
    wait_for_purge(&mut arrangement, RID_TCP).await?;

    arrangement.restart_broker().await?;
    outage.store(false, Ordering::SeqCst);
    arrangement.restart_acceptor(RID_TCP).await?;
    let link = arrangement
        .links
        .iter()
        .find(|p| p.rid == RID_TCP)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("TCP peer missing"))?;
    let transport = arrangement.reconnect(&link).await?;
    assert_eq!(transport, "tcp");
    wait_alive(&mut arrangement, RID_TCP, Duration::from_secs(30)).await?;
    arrangement
        .wait_for_flow(RID_TCP, Duration::from_secs(30))
        .await?;
    let list = arrangement.links().await?;
    let log_entries = list.iter().filter(|p| p.rid == RID_TCP).count();
    assert_eq!(
        log_entries, 1,
        "the reconnect does not create a duplicate registration"
    );
    let alive_count = list.iter().filter(|p| !p.dead).count();
    assert_eq!(
        alive_count, 3,
        "all three peers must be alive: {alive_count}"
    );
    println!(
        "BROKER_RECONNECT_AFTER_FAILURE tcp_alive=true records={log_entries} alive={alive_count} result=established"
    );

    verify_deliveries(&mut arrangement, &[RID_ENET, RID_RELAY], "after-reconnect").await?;
    arrangement.shutdown().await;
    println!(
        "BROKER_OK scenario=reconnect-after-failure in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}
