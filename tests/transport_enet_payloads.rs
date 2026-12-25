mod mixed_transport_support;

use anyhow::Result;
use mixed_transport_support::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const DIR: &str = "target/test-output/enet_payloads";
const RID_ENET: u64 = 970_801;
const RID_TCP: u64 = 970_802;
const MTU_ENET: usize = 1400;
const MAX_FRAME_SIZE: usize = 1514;

async fn measure_size(
    arrangement: &mut Arrangement,
    size: usize,
    repetitions: usize,
) -> Result<(u64, u64, u64)> {
    let before = arrangement.counter_set().await?;
    let measurements_before = arrangement.counters().await?;
    let mut injected = 0u64;
    for i in 0..repetitions {
        if arrangement
            .inject_frame_with(RID_ENET, (0x21u16 + (i as u16 % 200)) as u8, 0x21, size)
            .await?
        {
            injected += 1;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = arrangement.counter_set().await?;
    let measurements_after = arrangement.counters().await?;
    let received = after.frames.get(&RID_ENET).copied().unwrap_or(0)
        - before.frames.get(&RID_ENET).copied().unwrap_or(0);
    let invalid = measurements_after.1 - measurements_before.1;
    let seen_hash = arrangement
        .snapshots
        .get(&RID_ENET)
        .map(|r| r.hash.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(0);
    let hash_hub = arrangement.hub_hash_of(RID_ENET);
    assert_eq!(
        hash_hub, seen_hash,
        "size={size}: byte-for-byte integrity (hub hash {hash_hub:x} != acceptor hash {seen_hash:x})"
    );
    Ok((injected, received, invalid))
}

#[tokio::test]
async fn enet_payload_boundaries() -> Result<()> {
    let t0 = Instant::now();
    let dir = PathBuf::from(format!("{DIR}/boundaries"));
    let defs = vec![
        PeerDef {
            rid: RID_ENET,
            mode: Mode::Enet,
        },
        PeerDef {
            rid: RID_TCP,
            mode: Mode::Tcp,
        },
    ];
    let mut arrangement = Arrangement::new_with_port(&dir, &defs, 17441).await?;
    arrangement.start_acceptors().await?;
    let transports = arrangement.connect_all(50).await?;
    assert_eq!(transports.get(&RID_ENET).map(String::as_str), Some("enet"));
    assert_eq!(transports.get(&RID_TCP).map(String::as_str), Some("tcp"));
    arrangement
        .wait_for_peers(2, Duration::from_secs(30))
        .await?;
    arrangement
        .wait_for_flow(RID_ENET, Duration::from_secs(30))
        .await?;

    let mut lines =
        String::from("size,supported,injected,received,loss,invalid,expected_fragmentation\n");
    let backed = [1200usize, 1399, MTU_ENET];
    for size in backed {
        let (injected_count, rx, inv) = measure_size(&mut arrangement, size, 50).await?;
        assert_eq!(inv, 0, "size={size}: no invalid frame");
        assert_eq!(
            injected_count, rx,
            "size={size}: frame loss (injected {injected_count}, received {rx})"
        );
        lines.push_str(&format!(
            "{size},yes,{injected_count},{rx},0,{inv},one_datagram\n"
        ));
        println!(
            "ENET_PAYLOAD size={size} injected={injected_count} received={rx} loss=0 invalid={inv} one_datagram"
        );
    }

    let fragmented = [MTU_ENET + 1, 1500usize, MAX_FRAME_SIZE];
    for size in fragmented {
        let (injected_count, rx, inv) = measure_size(&mut arrangement, size, 50).await?;
        assert_eq!(inv, 0, "size={size}: no invalid frame");
        assert_eq!(
            injected_count, rx,
            "size={size}: fragmented frame loss (injected {injected_count}, received {rx})"
        );
        lines.push_str(&format!(
            "{size},yes,{injected_count},{rx},0,{inv},fragmented_above_{MTU_ENET}\n"
        ));
        println!(
            "ENET_PAYLOAD size={size} injected={injected_count} received={rx} loss=0 invalid={inv} fragmented_above_{MTU_ENET}"
        );
    }

    let (injected_count, rx, inv) = measure_size(&mut arrangement, MAX_FRAME_SIZE + 1, 20).await?;
    assert_eq!(
        inv,
        20,
        "size={}: the 20 frames above the maximum should have been refused at classification",
        MAX_FRAME_SIZE + 1
    );
    assert_eq!(rx, 0, "a size above the maximum must not be delivered");
    assert_eq!(
        injected_count, 0,
        "a size above the maximum must not be injected"
    );
    lines.push_str(&format!(
        "{},not,0,0,0,{inv},refused_by_classification\n",
        MAX_FRAME_SIZE + 1
    ));
    println!(
        "ENET_PAYLOAD_LIMIT size={} refused_invalid={inv}",
        MAX_FRAME_SIZE + 1
    );

    let measurements_before = arrangement.counters().await?;
    let plane = arrangement.plane().await?;
    let vip = arrangement.links[0].vip;
    let vip_hub = arrangement.vip_hub;
    let mut corrupted = marked_frame(0x33, vip_hub, vip, 256, epoch_micros());
    corrupted[24] ^= 0xff;
    plane.from_local(&corrupted);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let measurements_after = arrangement.counters().await?;
    assert_eq!(
        measurements_after.1 - measurements_before.1,
        1,
        "a frame with an invalid IPv4 checksum must be refused at classification"
    );
    println!("ENET_PAYLOAD_MALFORMED bad_checksum_refused=1");

    let (injected_count, rx, _inv) = measure_size(&mut arrangement, 256, 20).await?;
    assert_eq!(
        injected_count, rx,
        "the valid frame after the malformed one must pass"
    );
    println!("ENET_PAYLOAD_AFTER_MALFORMED injected={injected_count} received={rx} integrity_ok");

    let alive = arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == RID_ENET)
        .map(|p| !p.dead)
        .unwrap_or(false);
    assert!(
        alive,
        "the enet peer must stay alive after the negative cases"
    );
    let tcp_alive = arrangement
        .links()
        .await?
        .into_iter()
        .find(|p| p.rid == RID_TCP)
        .map(|p| !p.dead)
        .unwrap_or(false);
    assert!(tcp_alive, "the neighbouring tcp peer must not be affected");

    write_frame(&dir, "boundaries.csv", &lines)?;
    isolation_control(&mut arrangement, "boundaries").await?;
    arrangement.shutdown().await;
    println!(
        "ENET_PAYLOAD_OK mtu={MTU_ENET} max_classified={MAX_FRAME_SIZE} in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}

#[tokio::test]
async fn single_datagrams_above_mtu() -> Result<()> {
    let t0 = Instant::now();
    let dir = PathBuf::from(format!("{DIR}/datagrams"));
    let defs = vec![
        PeerDef {
            rid: RID_ENET,
            mode: Mode::Enet,
        },
        PeerDef {
            rid: RID_TCP,
            mode: Mode::Tcp,
        },
    ];
    let mut arrangement = Arrangement::new_with_port(&dir, &defs, 17442).await?;
    arrangement.start_acceptors().await?;
    let _ = arrangement.connect_all(50).await?;
    arrangement
        .wait_for_peers(2, Duration::from_secs(30))
        .await?;
    arrangement
        .wait_for_flow(RID_ENET, Duration::from_secs(30))
        .await?;

    let mut limit = String::new();
    for size in [1398usize, 1399, 1400, 1401, 1402] {
        let (injected_count, rx, inv) = measure_size(&mut arrangement, size, 30).await?;
        assert_eq!(inv, 0, "size={size}: no invalid");
        assert_eq!(injected_count, rx, "size={size}: no loss at the boundary");
        let region = if size <= MTU_ENET {
            "one_datagram"
        } else {
            "fragmented"
        };
        limit.push_str(&format!("{size},{region},{injected_count},{rx}\n"));
        println!(
            "ENET_PAYLOAD_BOUNDARY size={size} region={region} injected={injected_count} received={rx}"
        );
    }
    write_frame(&dir, "boundary_datagram.csv", &limit)?;
    let _: () = ();
    arrangement.shutdown().await;
    println!(
        "ENET_PAYLOAD_OK one_datagram_up_to={MTU_ENET} fragmented_above in {:.1}s",
        t0.elapsed().as_secs_f32()
    );
    Ok(())
}
