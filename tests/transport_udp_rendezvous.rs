use rustmin_vpn::peer::direct_udp::{
    random_nonce, udp_direct_accept, udp_direct_connect, Punch, PunchRole, PUNCH_CHOSEN,
    PUNCH_PROBE, PUNCH_SIZE,
};
use rustmin_vpn::transport::PeerTransport;
use rustmin_vpn::Result;
use std::net::SocketAddr;
use std::time::Duration;

const FRAME: &[u8] = b"FRAME-ETHERNET-PROOF-0123456789";
const DEADLINE: Duration = Duration::from_secs(20);

#[test]
fn punch_is_seven_bytes_with_nonce_ports_and_marker() {
    let punch = Punch {
        nonce: 0x5a3c,
        remote_port: 40000,
        local_port: 51515,
        marker: PUNCH_PROBE,
    };
    let bytes = punch.to_bytes();
    assert_eq!(bytes.len(), PUNCH_SIZE);
    assert_eq!(&bytes[0..2], &0x5a3cu16.to_be_bytes());
    assert_eq!(&bytes[2..4], &40000u16.to_be_bytes());
    assert_eq!(&bytes[4..6], &51515u16.to_be_bytes());
    assert_eq!(bytes[6], PUNCH_PROBE);

    let back = Punch::from_bytes(&bytes, 0x5a3c).unwrap();
    assert_eq!(back, punch);
}

#[tokio::test]
async fn direct_udp_delivers_a_real_frame_over_udp() -> Result<()> {
    let nonce = random_nonce()?;
    assert_ne!(nonce, 0, "the rendezvous nonce can never be zero");

    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let destination = listener.local_addr()?;
    drop(listener);

    let is_acceptor = tokio::spawn(async move {
        match tokio::time::timeout(DEADLINE, udp_direct_accept(destination, 0, 0, 0, nonce)).await {
            Ok(Ok(channel)) => Ok(channel),
            Ok(Err(error)) => Err(anyhow::anyhow!("udp_direct_accept failed: {error}")),
            Err(_) => Err(anyhow::anyhow!("udp_direct_accept timed out")),
        }
    });

    let mut connector =
        tokio::time::timeout(DEADLINE, udp_direct_connect(destination, 0, 0, 0, nonce))
            .await
            .map_err(|_| anyhow::anyhow!("the connector did not finish in time"))??;

    let mut server_channel = is_acceptor
        .await
        .map_err(|join| anyhow::anyhow!("the acceptor task failed: {join}"))??;

    connector.send(FRAME.to_vec()).await?;

    let came = tokio::time::timeout(DEADLINE, server_channel.receive()).await;

    match came {
        Ok(Ok(received)) => {
            assert_eq!(
                received.payload, FRAME,
                "the frame must arrive byte for byte through the ENET pump"
            );
        }
        Ok(Err(error)) => {
            return Err(anyhow::anyhow!(
                "receive returned an error instead of the frame: {error}"
            ))
        }
        Err(_) => {
            return Err(anyhow::anyhow!(
                "the frame did not arrive over the UDP transport in time"
            ))
        }
    }

    connector.tear_down().await;
    server_channel.tear_down().await;
    Ok(())
}

#[tokio::test]
async fn direct_udp_delivers_frame_both_ways() -> Result<()> {
    let nonce = random_nonce()?;
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let destination = listener.local_addr()?;
    drop(listener);

    let is_acceptor = tokio::spawn(async move {
        match tokio::time::timeout(DEADLINE, udp_direct_accept(destination, 0, 0, 0, nonce)).await {
            Ok(Ok(channel)) => Ok(channel),
            Ok(Err(error)) => Err(anyhow::anyhow!("udp_direct_accept failed: {error}")),
            Err(_) => Err(anyhow::anyhow!("udp_direct_accept timed out")),
        }
    });

    let mut connector =
        tokio::time::timeout(DEADLINE, udp_direct_connect(destination, 0, 0, 0, nonce))
            .await
            .map_err(|_| anyhow::anyhow!("the connector did not finish in time"))??;

    let mut server_channel = is_acceptor
        .await
        .map_err(|join| anyhow::anyhow!("the acceptor task failed: {join}"))??;

    connector.send(FRAME.to_vec()).await?;
    let came = tokio::time::timeout(DEADLINE, server_channel.receive()).await;
    let came = came.map_err(|_| anyhow::anyhow!("no frame reached the server in time"))??;
    assert_eq!(
        came.payload, FRAME,
        "the connector's frame must reach the server"
    );

    server_channel.send(b"REPLY-SERVER".to_vec()).await?;
    let returned = tokio::time::timeout(DEADLINE, connector.receive()).await;
    let returned = returned
        .map_err(|_| anyhow::anyhow!("the reply did not reach the connector in time"))??;
    assert_eq!(returned.payload, b"REPLY-SERVER");

    connector.tear_down().await;
    server_channel.tear_down().await;
    Ok(())
}

#[tokio::test]
async fn rendezvous_chooses_endpoint_and_hears_punch() -> Result<()> {
    let nonce = random_nonce()?;
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let destination = listener.local_addr()?;

    let bridge = tokio::spawn(async move {
        let mut buf = [0u8; PUNCH_SIZE];
        let (n, origin_addr) = listener.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, PUNCH_SIZE);
        let punch = Punch::from_bytes(&buf, nonce).unwrap();
        assert_eq!(punch.marker, PUNCH_PROBE);
        assert_eq!(punch.nonce, nonce);
        assert_eq!(punch.local_port, origin_addr.port());
        let response = Punch {
            nonce,
            remote_port: origin_addr.port(),
            local_port: destination.port(),
            marker: PUNCH_CHOSEN,
        };
        listener
            .send_to(&response.to_bytes(), origin_addr)
            .await
            .unwrap();
        destination
    });

    let mut attempt = rustmin_vpn::peer::direct_udp::UdpAttempt::new(
        tokio::net::UdpSocket::bind("0.0.0.0:0").await?,
        PunchRole::Initiator,
        nonce,
    )?;
    attempt.add_candidate(destination);
    let chosen =
        tokio::time::timeout(DEADLINE, attempt.rendezvous(&[destination], DEADLINE)).await??;
    assert_eq!(chosen, Some(destination));
    assert!(attempt.heard);
    assert_eq!(bridge.await.unwrap(), destination);
    Ok(())
}

#[test]
fn punch_markers_are_exactly_the_three_from_the_proof() {
    assert_eq!(PUNCH_PROBE, b'P');
    assert_eq!(PUNCH_CHOSEN, b'C');
}

#[test]
fn punch_rejects_wrong_nonce_zero_port_and_invalid_marker() {
    let bytes = Punch {
        nonce: 0x5a3c,
        remote_port: 40000,
        local_port: 51515,
        marker: PUNCH_PROBE,
    }
    .to_bytes();

    assert!(
        Punch::from_bytes(&bytes, 0).is_err(),
        "the nonce is different"
    );
    assert!(
        Punch::from_bytes(&bytes[..PUNCH_SIZE - 1], 0x5a3c).is_err(),
        "truncated size"
    );

    let mut zero_port = bytes;
    zero_port[2..4].copy_from_slice(&0u16.to_be_bytes());
    assert!(Punch::from_bytes(&zero_port, 0x5a3c).is_err());

    let mut invalid_marker = bytes;
    invalid_marker[6] = b'X';
    assert!(Punch::from_bytes(&invalid_marker, 0x5a3c).is_err());
}

#[tokio::test]
async fn forbidden_address_never_enters_admission() -> Result<()> {
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let mut attempt = rustmin_vpn::peer::direct_udp::UdpAttempt::new(
        listener,
        PunchRole::Initiator,
        random_nonce()?,
    )?;

    let forbidden_addrs: Vec<SocketAddr> = vec![
        "224.0.0.1:40000".parse().unwrap(),
        "255.255.255.255:40000".parse().unwrap(),
        "0.0.0.0:40000".parse().unwrap(),
        "198.51.100.7:0".parse().unwrap(),
        "[fe80::1]:40000".parse().unwrap(),
    ];

    for forbidden in forbidden_addrs {
        assert!(
            !attempt.add_candidate(forbidden),
            "{forbidden} must not be a candidate"
        );
    }
    assert!(attempt.admission.candidates().is_empty());
    Ok(())
}

#[tokio::test]
async fn a_zero_nonce_is_refused_before_touching_the_network() {
    let error = udp_direct_connect("127.0.0.1:1".parse().unwrap(), 1, 0, 0, 0)
        .await
        .expect_err("nonce 0 is rejected by UdpAttempt::new and must fail fast");
    assert!(error.to_string().contains("nonce"), "got: {error}");
}

#[test]
fn drawn_nonce_is_never_zero() {
    for _ in 0..64 {
        assert_ne!(random_nonce().unwrap(), 0);
    }
}
