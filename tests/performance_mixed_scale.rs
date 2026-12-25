mod mixed_transport_support;

use anyhow::Result;
use mixed_transport_support::*;
use rustmin_vpn::daemon::ipc::{IpcCommand, IpcResponse};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const DIR: &str = "target/test-output/mixed_scale";

async fn wait_alive(arrangement: &mut Arrangement, rid: u64, deadline: Duration) -> Result<()> {
    let finish = Instant::now() + deadline;
    loop {
        let view = arrangement
            .links()
            .await?
            .into_iter()
            .find(|p| p.rid == rid);
        if let Some(p) = view {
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

fn mixed_defs(n_tcp: usize, n_enet: usize, n_relay: usize, base: u64) -> Vec<PeerDef> {
    let mut defs = Vec::new();
    for i in 0..n_tcp {
        defs.push(PeerDef {
            rid: base + i as u64,
            mode: Mode::Tcp,
        });
    }
    for i in 0..n_enet {
        defs.push(PeerDef {
            rid: base + 100 + i as u64,
            mode: Mode::Enet,
        });
    }
    for i in 0..n_relay {
        defs.push(PeerDef {
            rid: base + 200 + i as u64,
            mode: Mode::Relay,
        });
    }
    defs
}

fn expected_transport(mode: Mode) -> &'static str {
    match mode {
        Mode::Tcp => "tcp",
        Mode::Enet => "enet",
        Mode::Relay => "relay",
    }
}

async fn wait_for_peer_gone(
    arrangement: &mut Arrangement,
    rid: u64,
    deadline: Duration,
) -> Result<bool> {
    let finish = Instant::now() + deadline;
    loop {
        let view = arrangement.links().await?;
        let still = view.iter().find(|p| p.rid == rid);
        match still {
            None => return Ok(true),
            Some(p) if p.dead => return Ok(true),
            _ => {}
        }
        if Instant::now() > finish {
            return Ok(false);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn inject_traffic(arrangement: &mut Arrangement, dur: Duration) -> Result<u64> {
    let plane = arrangement.plane().await?;
    let links = arrangement.links.clone();
    let vip_hub = arrangement.vip_hub;
    let finish = Instant::now() + dur;
    let mut injected_count = 0u64;
    while Instant::now() < finish {
        for link in &links {
            let frame = marked_frame(0x77, vip_hub, link.vip, 256, epoch_micros());
            if plane.from_local(&frame) == 1 {
                injected_count += 1;
            }
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Ok(injected_count)
}

async fn verify_topology(
    name: &str,
    port: u16,
    n_tcp: usize,
    n_enet: usize,
    n_relay: usize,
    base: u64,
) -> Result<()> {
    let t0 = Instant::now();
    let n = n_tcp + n_enet + n_relay;
    let dir = PathBuf::from(format!("{DIR}/{name}"));
    let defs = mixed_defs(n_tcp, n_enet, n_relay, base);
    let mut arrangement = Arrangement::new_with_port(&dir, &defs, port).await?;
    arrangement.start_acceptors().await?;
    let transports = arrangement.connect_all(50).await?;

    let mut layout = String::new();
    for link in &arrangement.links {
        let t = transports
            .get(&link.rid)
            .cloned()
            .unwrap_or_else(|| "WITHOUT-TRANSPORT".to_string());
        layout.push_str(&format!(
            "rid={} mode={} vip={:?} transport={t}\n",
            link.rid,
            link.mode.as_str(),
            link.vip
        ));
        assert_eq!(
            t,
            expected_transport(link.mode),
            "topology={name}: peer {} (mode {}) had to win {t}",
            link.rid,
            link.mode.as_str()
        );
    }
    write_frame(&dir, "topology.txt", &layout)?;
    println!("SCALE_TOPOLOGY {name} peers={n}\n{layout}");

    arrangement
        .wait_for_peers(n, Duration::from_secs(60))
        .await?;
    let seen_list = arrangement.links().await?;
    assert_eq!(
        seen_list.len(),
        n,
        "topology={name}: the plane has exactly {n} peers"
    );
    let mut seen_rids: Vec<u64> = seen_list.iter().map(|p| p.rid).collect();
    seen_rids.sort_unstable();
    let mut expected_rids: Vec<u64> = arrangement.links.iter().map(|p| p.rid).collect();
    expected_rids.sort_unstable();
    assert_eq!(
        seen_rids, expected_rids,
        "topology={name}: unique identities in the plane"
    );
    let mut vips: Vec<[u8; 4]> = seen_list.iter().map(|p| p.vip).collect();
    vips.sort_unstable();
    vips.dedup();
    assert_eq!(vips.len(), n, "topology={name}: unique VIPs");
    let mut macs: Vec<Vec<u8>> = seen_list
        .iter()
        .map(|p| p.peer_mac.as_ref().to_vec())
        .collect();
    macs.sort();
    macs.dedup();
    assert_eq!(macs.len(), n, "topology={name}: unique MACs");

    let verification: Vec<(u64, [u8; 4])> =
        arrangement.links.iter().map(|p| (p.rid, p.vip)).collect();
    for (rid, vip) in verification {
        let seen = arrangement
            .wait_for_peer(rid, Duration::from_secs(30))
            .await?;
        assert_eq!(seen.vip, vip, "topology={name}: VIP of peer {rid}");
        assert!(!seen.dead, "topology={name}: peer {rid} is alive");
        arrangement
            .wait_for_flow(rid, Duration::from_secs(90))
            .await?;
    }
    println!("SCALE_FLOW_BOTH_WAYS {name} peers={n}");

    isolation_control(&mut arrangement, name).await?;
    broadcast_control(&mut arrangement, name).await?;

    let rid_to_remove = arrangement
        .links
        .iter()
        .find(|p| p.mode == Mode::Tcp)
        .map(|p| p.rid)
        .ok_or_else(|| anyhow::anyhow!("topology without a TCP peer"))?;
    let injected_count = inject_traffic(&mut arrangement, Duration::from_millis(1000)).await?;
    println!("SCALE_TRAFFIC {name} injected={injected_count}");
    match arrangement
        .control
        .send_command(&IpcCommand::ClosePeerLink { rid: rid_to_remove })
        .await?
    {
        IpcResponse::Success { message } => {
            println!("SCALE_DISCONNECT {name} rid={rid_to_remove} {message}")
        }
        other_value => {
            println!("SCALE_DISCONNECT {name} rid={rid_to_remove} reply={other_value:?}")
        }
    }
    let vanished =
        wait_for_peer_gone(&mut arrangement, rid_to_remove, Duration::from_secs(15)).await?;
    assert!(
        vanished,
        "topology={name}: removed peer {rid_to_remove} should have left the plane or died"
    );
    let alive_count: Vec<u64> = arrangement
        .links()
        .await?
        .into_iter()
        .filter(|p| !p.dead && p.rid != rid_to_remove)
        .map(|p| p.rid)
        .collect();
    assert_eq!(
        alive_count.len(),
        n - 1,
        "topology={name}: exactly {} live peers should remain, got {alive_count:?}",
        n - 1
    );
    let before: HashMap<u64, u64> = arrangement
        .counter_set()
        .await?
        .frames
        .into_iter()
        .filter(|(rid, _)| alive_count.contains(rid))
        .collect();
    for rid in &alive_count {
        let link = arrangement
            .links
            .iter()
            .find(|p| p.rid == *rid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("peer {rid} is not in the arrangement"))?;
        let plane = arrangement.plane().await?;
        let frame = marked_frame(0x78, arrangement.vip_hub, link.vip, 64, epoch_micros());
        assert_eq!(
            plane.from_local(&frame),
            1,
            "topology={name}: survivor {rid} still receives"
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = arrangement.counter_set().await?;
    for rid in &alive_count {
        let delta =
            after.frames.get(rid).copied().unwrap_or(0) - before.get(rid).copied().unwrap_or(0);
        assert!(
            delta >= 1,
            "topology={name}: survivor {rid} did not carry the frame ({delta})"
        );
    }
    println!("SCALE_AFTER_REMOVAL {name} alive={:?}", alive_count);

    arrangement.restart_acceptor(rid_to_remove).await?;
    let peer_reconnect = arrangement
        .links
        .iter()
        .find(|p| p.rid == rid_to_remove)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("peer {rid_to_remove} is not in the arrangement"))?;
    let transport = arrangement.reconnect(&peer_reconnect).await?;
    assert_eq!(
        transport,
        expected_transport(Mode::Tcp),
        "topology={name}: the reconnected peer should have come back over the direct path"
    );
    wait_alive(&mut arrangement, rid_to_remove, Duration::from_secs(60)).await?;
    arrangement
        .wait_for_flow(rid_to_remove, Duration::from_secs(60))
        .await?;
    let repos = arrangement.links().await?;
    let occurrences = repos.iter().filter(|p| p.rid == rid_to_remove).count();
    assert_eq!(
        occurrences, 1,
        "topology={name}: the reconnected peer appears exactly once"
    );
    let alive_final = repos.iter().filter(|p| !p.dead).count();
    assert_eq!(
        alive_final, n,
        "topology={name}: all {n} live peers should be back, got {alive_final}"
    );
    println!("SCALE_RECONNECT {name} rid={rid_to_remove} transport={transport} result=established");

    isolation_control(&mut arrangement, &format!("{name}-after-reconnect")).await?;

    arrangement.shutdown().await;
    println!(
        "SCALE_OK {name} peers={n} tcp={n_tcp} enet={n_enet} relay={n_relay} in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn scale_2_mixed_peers() -> Result<()> {
    verify_topology("scale-2", 17411, 1, 1, 0, 970_201).await
}

#[tokio::test]
async fn scale_3_mixed_peers() -> Result<()> {
    verify_topology("scale-3", 17412, 1, 1, 1, 970_301).await
}

#[tokio::test]
async fn scale_5_mixed_peers() -> Result<()> {
    verify_topology("scale-5", 17413, 2, 2, 1, 970_401).await
}

#[tokio::test]
async fn scale_10_mixed_peers() -> Result<()> {
    verify_topology("scale-10", 17414, 4, 3, 3, 970_501).await
}
