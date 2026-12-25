use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::transport::PeerTransport;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_channel_liveness() {
    let nonce = random_nonce().unwrap();
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = probe.local_addr().unwrap();
    drop(probe);
    let (a, b) = tokio::join!(
        udp_direct_accept(destination, 0, 0, 0, nonce),
        udp_direct_connect(destination, 0, 0, 0, nonce),
    );
    let (mut local, mut far) = (a.expect("acceptor"), b.expect("initiator"));
    local.send(vec![1u8; 64]).await.expect("local send");
    far.receive().await.expect("receive on the far side");
    println!("PROVE_PEER_OK");
    drop(far);
    println!("PROVE_FAR_DROP");
    let start = std::time::Instant::now();
    loop {
        let _ = local.send(vec![2u8; 64]).await;
        match tokio::time::timeout(std::time::Duration::from_millis(50), local.receive()).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                println!("PROVE_RECEIVE_ERROR {e} in {:?}", start.elapsed());
                return;
            }
            Err(_) => {}
        }
        if start.elapsed() > std::time::Duration::from_secs(45) {
            println!("PROVE_NEVER_CLOSED {:?}", start.elapsed());
            return;
        }
    }
}
