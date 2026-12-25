use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::relay::tcp::{relay_connect_raw, Hello, PairingResponse, Ticket, TICKET_LEN};
use std::io::{Read, Write};
use std::time::Duration;

const RID_OPENER: u64 = 960_001;
const RID_RESPONDER: u64 = 960_002;
const VIP_OPENER: [u8; 4] = [26, 0, 0, 1];
const VIP_RESPONDER: [u8; 4] = [26, 0, 0, 2];
const SECRET: &[u8] = b"secret-path-relay";
const DEADLINE: Duration = Duration::from_secs(5);

fn args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    }
}

fn frame(dst: [u8; 4], load: u8) -> Vec<u8> {
    let mut frame_bytes = Vec::with_capacity(60);
    frame_bytes.extend_from_slice(&rustmin_vpn::ethernet::mac_for_vip(dst));
    frame_bytes.extend_from_slice(&rustmin_vpn::ethernet::mac_for_vip([26, 0, 0, 9]));
    frame_bytes.extend_from_slice(&0x0806u16.to_be_bytes());
    frame_bytes.extend_from_slice(&0x0001u16.to_be_bytes());
    frame_bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    frame_bytes.push(6);
    frame_bytes.push(4);
    frame_bytes.extend_from_slice(&1u16.to_be_bytes());
    frame_bytes.extend_from_slice(&rustmin_vpn::ethernet::mac_for_vip([26, 0, 0, 9]));
    frame_bytes.extend_from_slice(&[26, 0, 0, 9]);
    frame_bytes.extend_from_slice(&[0xff; 6]);
    frame_bytes.extend_from_slice(&dst);
    frame_bytes.resize(60, load);
    frame_bytes
}

fn write_framed(w: &mut std::net::TcpStream, body_bytes: &[u8]) {
    let mut frame = Vec::with_capacity(4 + body_bytes.len());
    frame.extend_from_slice(&(body_bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(body_bytes);
    w.write_all(&frame).expect("write to the relay");
    w.flush().expect("flush of the relay");
}

fn read_framed(r: &mut std::net::TcpStream) -> Vec<u8> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head)
        .expect("read the header of the relay");
    let body_bytes = u32::from_be_bytes(head) as usize;
    assert!(
        body_bytes > 0 && body_bytes < 1 << 16,
        "impossible body: {body_bytes}"
    );
    let mut body_bytes = vec![0u8; body_bytes];
    r.read_exact(&mut body_bytes)
        .expect("read the body of the relay");
    body_bytes
}

async fn relay_server(listener: tokio::net::TcpListener, forward: bool) {
    let a = listener.accept().await.unwrap().0.into_std().unwrap();
    let b = listener.accept().await.unwrap().0.into_std().unwrap();
    let service = tokio::task::spawn_blocking(move || {
        for s in [&a, &b] {
            s.set_nonblocking(false).unwrap();
            s.set_read_timeout(Some(DEADLINE)).unwrap();
        }
        let mut ra = a.try_clone().unwrap();
        let hello_a = Hello::from_bytes(&read_framed(&mut ra)).expect("hello A");
        let mut rb = b.try_clone().unwrap();
        let hello_b = Hello::from_bytes(&read_framed(&mut rb)).expect("hello B");
        assert_eq!(
            hello_a.ticket, hello_b.ticket,
            "the relay pairs only tickets that match"
        );

        let response = PairingResponse { kind: 2 };
        write_framed(&mut a.try_clone().unwrap(), &response.to_bytes());
        write_framed(&mut b.try_clone().unwrap(), &response.to_bytes());

        if !forward {
            std::thread::sleep(Duration::from_secs(2));
            return;
        }

        let (mut ra, mut wa) = (a.try_clone().unwrap(), a.try_clone().unwrap());
        let (mut rb2, mut wb) = (b.try_clone().unwrap(), b);
        let ia = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match ra.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if wb.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let ib = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match rb2.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if wa.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        let _ = ia.join();
        let _ = ib.join();
    });
    let _ = service.await;
}

#[tokio::test]
async fn frames_cross_relay_both_ways() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let relay = tokio::spawn(relay_server(listener, true));
    let ticket = Ticket::try_from_bytes(&[0x5a; TICKET_LEN]).unwrap();

    let (side_a, side_b) = tokio::join!(
        relay_connect_raw(&address, &ticket, DEADLINE),
        relay_connect_raw(&address, &ticket, DEADLINE),
    );
    let (ar, aw) = side_a.expect("side A paired at the relay");
    let (br, bw) = side_b.expect("side B paired at the relay");

    let responder = tokio::spawn(async move {
        PeerLink::accept(
            br,
            bw,
            args(RID_RESPONDER, RID_OPENER, VIP_RESPONDER, VIP_OPENER),
        )
        .await
        .expect("responder handshake over the relay")
    });
    let mut opener = PeerLink::open(
        ar,
        aw,
        args(RID_OPENER, RID_RESPONDER, VIP_OPENER, VIP_RESPONDER),
    )
    .await
    .expect("opener handshake over the relay");
    let mut responder = responder.await.unwrap();

    assert_eq!(opener.rid, RID_RESPONDER);
    assert_eq!(responder.rid, RID_OPENER);

    opener.enqueue(frame(VIP_RESPONDER, 0xa7));
    let came = tokio::time::timeout(Duration::from_secs(5), responder.receive_frame())
        .await
        .expect("A→B deadline")
        .expect("A→B frame over the relay");
    assert_eq!(came.len(), 60, "the frame must arrive whole over the relay");
    assert_eq!(came[59], 0xa7);
    assert_eq!(&came[..14], &frame(VIP_RESPONDER, 0xa7)[..14]);

    responder.enqueue(frame(VIP_OPENER, 0x3c));
    let returned = tokio::time::timeout(Duration::from_secs(5), opener.receive_frame())
        .await
        .expect("B→A deadline")
        .expect("B→A frame over the relay");
    assert_eq!(returned[59], 0x3c);

    let sum = opener.rx_bytes.load(std::sync::atomic::Ordering::SeqCst)
        + responder.rx_bytes.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(sum, 120, "each side received exactly one 60-byte frame");

    relay.abort();
}

#[tokio::test]
async fn no_relay_forwarding_means_no_delivery() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let relay = tokio::spawn(relay_server(listener, false));
    let ticket = Ticket::try_from_bytes(&[0x11; TICKET_LEN]).unwrap();

    let (side_a, side_b) = tokio::join!(
        relay_connect_raw(&address, &ticket, DEADLINE),
        relay_connect_raw(&address, &ticket, DEADLINE),
    );
    let (ar, aw) = side_a.expect("side A paired");
    let (br, bw) = side_b.expect("side B paired");

    let responder = tokio::spawn(async move {
        PeerLink::accept(
            br,
            bw,
            args(RID_RESPONDER, RID_OPENER, VIP_RESPONDER, VIP_OPENER),
        )
        .await
    });
    let opener = tokio::spawn(async move {
        PeerLink::open(
            ar,
            aw,
            args(RID_OPENER, RID_RESPONDER, VIP_OPENER, VIP_RESPONDER),
        )
        .await
    });

    let _ = tokio::time::timeout(Duration::from_secs(6), async {
        if let (Ok(Ok(a)), Ok(Ok(mut e))) = (opener.await, responder.await) {
            a.enqueue(frame(VIP_RESPONDER, 0x99));
            let came = tokio::time::timeout(Duration::from_secs(3), e.receive_frame()).await;
            assert!(came.is_err(), "without forwarding there can be no delivery");
        }
    })
    .await;
    relay.abort();
}

#[tokio::test]
async fn incompatible_tickets_do_not_pair() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();

    let relay = tokio::spawn(async move {
        let a = listener.accept().await.unwrap().0.into_std().unwrap();
        let b = listener.accept().await.unwrap().0.into_std().unwrap();
        for s in [&a, &b] {
            s.set_nonblocking(false).unwrap();
            s.set_read_timeout(Some(DEADLINE)).unwrap();
        }
        let mut ra = a.try_clone().unwrap();
        let mut rb = b.try_clone().unwrap();
        let ha = Hello::from_bytes(&read_framed(&mut ra)).unwrap();
        let hb = Hello::from_bytes(&read_framed(&mut rb)).unwrap();
        assert_ne!(ha.ticket, hb.ticket, "different tickets do not pair");
    });

    let ticket_a = Ticket::try_from_bytes(&[0x01; TICKET_LEN]).unwrap();
    let ticket_b = Ticket::try_from_bytes(&[0x02; TICKET_LEN]).unwrap();
    let (la, lb) = tokio::join!(
        relay_connect_raw(&address, &ticket_a, DEADLINE),
        relay_connect_raw(&address, &ticket_b, DEADLINE),
    );
    assert!(
        la.is_err() && lb.is_err(),
        "mismatched tickets must not produce a paired channel"
    );
    relay.abort();
}
