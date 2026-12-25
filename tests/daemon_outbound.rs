use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::mac_for_vip;
use rustmin_vpn::ethernet::NodeAddr;
use rustmin_vpn::orchestration::{AttemptState, DialTarget, RaceTimings, TransportOrchestrator};
use rustmin_vpn::peer::direct_tcp::{preamble_is_valid, preamble_response, PREAMBLE_SIZE};
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{ClientOp, NewConnection, ServerOp, TcpCandidates};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::relay::tcp::{Ticket, TICKET_LEN};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RID_INITIATOR: u64 = 960_001;
const RID_ACCEPTOR: u64 = 960_002;
const VIP_INITIATOR: [u8; 4] = [26, 0, 0, 1];
const VIP_ACCEPTOR: [u8; 4] = [26, 0, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential";
const PEER_SECRET: &[u8] = b"broker-secret-op11";
const OFFER_CID: u64 = 0x5152_5354_5556_5758;
const OFFER_SID: u32 = 0x0c1d;

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_CID: TlvTag = TlvTag(0x0200_01c1);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);
const TAG_RELAY_OFFER: TlvTag = TlvTag(0x0000_123f);
const TAG_HOST_RELAY: TlvTag = TlvTag(0x0300_01cb);
const TAG_RELAY_PORT: TlvTag = TlvTag(0x0100_01cc);
const TAG_TICKET: TlvTag = TlvTag(0x0900_01ca);
const TAG_RELAY_KIND: TlvTag = TlvTag(0x0100_01df);

struct Scenario {
    dir: std::path::PathBuf,
    module: Vec<u8>,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    refuse: bool,
    requested_rid: u64,
    offered_rid: u64,
    with_relay: bool,
    relay_only: bool,
}

impl Scenario {
    fn new(
        name: &str,
        refuse: bool,
        requested_rid: u64,
        offered_rid: u64,
        with_relay: bool,
        relay_only: bool,
    ) -> Result<Self> {
        let dir = std::path::PathBuf::from(format!("target/test-output/outbound/{name}"));
        std::fs::create_dir_all(&dir)?;
        for name in ["modulus", "broker", "acceptor", "relay_port", "relay_end"] {
            let _ = std::fs::remove_file(dir.join(name));
        }
        let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
        let module = rsa.n().to_vec();
        std::fs::write(dir.join("modulus"), hex(&module))?;
        Ok(Self {
            dir,
            module,
            rsa,
            refuse,
            requested_rid,
            offered_rid,
            with_relay,
            relay_only,
        })
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }

    fn read_address(&self, name: &str) -> Result<std::net::SocketAddr> {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(t) = std::fs::read_to_string(self.dir.join(name)) {
                let t = t.trim();
                if !t.is_empty() {
                    return t
                        .parse()
                        .map_err(|e| anyhow::anyhow!("invalid address for {name} ({t}): {e}"));
                }
            }
            if std::time::Instant::now() > deadline {
                return Err(anyhow::anyhow!(
                    "{name} did not publish an address within 20 s"
                ));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

fn msg_login_complete(server_id: u32) -> Vec<u8> {
    let mut msg = TlvEncoder::new();
    msg.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    msg.int64(TAG_RID, RID_INITIATOR).unwrap();
    msg.int32(TAG_SERVER_ID, server_id).unwrap();
    msg.into_inner()
}

fn relay_offer_msg(cid: u64, destination: std::net::SocketAddr, ticket: &[u8]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::RelayOffer as u32)
        .unwrap();
    enc.int64(TAG_CID, cid).unwrap();
    enc.open(TAG_RELAY_OFFER).unwrap();
    enc.text(TAG_HOST_RELAY, &destination.ip().to_string())
        .unwrap();
    enc.int32(TAG_RELAY_PORT, destination.port() as u32)
        .unwrap();
    enc.buffer(TAG_TICKET, ticket).unwrap();
    enc.close().unwrap();
    enc.into_inner()
}

fn refusal_msg(cid: u64) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::Refusal as u32)
        .unwrap();
    enc.int64(TAG_CID, cid).unwrap();
    enc.into_inner()
}

fn client_opcode(plain: &[u8]) -> Option<u32> {
    TlvMessage::parse(plain).ok()?.get_u32(CLIENT_DIRECTION)
}

fn login_target_rid(plain: &[u8]) -> Option<u64> {
    TlvMessage::parse(plain).ok()?.get_u64(TAG_TARGET_RID)
}

fn split(s: TcpStream) -> (TcpStream, TcpStream) {
    s.set_nonblocking(false).unwrap();
    let r = s.try_clone().unwrap();
    (r, s)
}

fn run_broker(c: &Scenario) -> Result<std::thread::JoinHandle<anyhow::Result<()>>> {
    let listen_socket = c.path("broker");
    let acceptor_file = c.path("acceptor");
    let relay_file2 = if c.with_relay {
        Some(c.path("relay_port"))
    } else {
        None
    };
    let refuse = c.refuse;
    let offered_rid = c.offered_rid;
    let requested_rid = c.requested_rid;
    let relay_only = c.relay_only;
    let ticket = vec![0x7e; TICKET_LEN];
    let rsa = c.rsa.clone();

    Ok(std::thread::spawn(move || {
        let private_key = PrivateKey::from_rsa(rsa);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        std::fs::write(listen_socket.as_str(), listener.local_addr()?.to_string())?;
        println!("BROKER_LISTENING {}", listener.local_addr()?);

        let (stream, origin_addr) = listener.accept()?;
        println!("BROKER_SESSION {origin_addr}");
        stream.set_read_timeout(Some(Duration::from_secs(90)))?;
        stream.set_write_timeout(Some(Duration::from_secs(90)))?;
        let (r, w) = split(stream);
        let mut secret_b = [0u8; 64];
        openssl::rand::rand_bytes(&mut secret_b).map_err(|e| anyhow::anyhow!("rand: {e}"))?;
        let mut salt = [0u8; 16];
        openssl::rand::rand_bytes(&mut salt).map_err(|e| anyhow::anyhow!("rand: {e}"))?;
        let auth = Authenticator {
            secret_bytes: Box::new(move |_p, _i| Some(ShCredential::Password(CREDENTIAL.to_vec()))),
        };
        let accepts = accept_server(
            r,
            w,
            vec![0u8; 65536],
            vec![0u8; 65536],
            &private_key,
            &auth,
            &salt,
            &secret_b,
        )
        .map_err(|e| anyhow::anyhow!("accept_server: {e}"))?;
        assert_eq!(accepts.purpose, 5, "the session must be purpose 5");
        let mut session: SecureSession<TcpStream, TcpStream> = accepts.session;

        let login = session
            .receive()
            .map_err(|e| anyhow::anyhow!("login: {e}"))?;
        assert_eq!(client_opcode(&login), Some(ClientOp::Login as u32));
        let request =
            login_target_rid(&login).ok_or_else(|| anyhow::anyhow!("login without target_rid"))?;
        assert_eq!(
            request, requested_rid,
            "the login target must be the requested peer"
        );
        session
            .send(&msg_login_complete(OFFER_SID))
            .map_err(|e| anyhow::anyhow!("op 21: {e}"))?;
        let nc = NewConnection {
            cid: OFFER_CID,
            rid: offered_rid,
            secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
        };
        session
            .send(&nc.as_bytes())
            .map_err(|e| anyhow::anyhow!("op 11: {e}"))?;
        println!("BROKER_OFFER cid={OFFER_CID:x} rid={offered_rid}");

        if refuse {
            session
                .send(&refusal_msg(OFFER_CID))
                .map_err(|e| anyhow::anyhow!("op 44: {e}"))?;
            // The client still sends after the refusal. A close now would make that fail, and the
            // client would not read the refusal.
            while session.receive().is_ok() {}
            println!("BROKER_REFUSED");
            return Ok(());
        }

        if !relay_only {
            let op2 = session
                .receive()
                .map_err(|e| anyhow::anyhow!("op 2: {e}"))?;
            assert_eq!(
                client_opcode(&op2),
                Some(ClientOp::TcpCandidates as u32),
                "op 2 follows op 11"
            );
            let is_acceptor: std::net::SocketAddr = std::fs::read_to_string(&acceptor_file)?
                .trim()
                .parse()
                .map_err(|e| anyhow::anyhow!("acceptor port: {e}"))?;
            let candidate_list = TcpCandidates {
                cid: OFFER_CID,
                candidates: vec![is_acceptor],
            };
            session
                .send(&candidate_list.as_bytes())
                .map_err(|e| anyhow::anyhow!("op 6: {e}"))?;
            println!("BROKER_CANDIDATES {is_acceptor}");
        }

        let op22 = session
            .receive()
            .map_err(|e| anyhow::anyhow!("op 22: {e}"))?;
        assert_eq!(
            client_opcode(&op22),
            Some(ClientOp::RelayRequest as u32),
            "op 22 follows op 2"
        );
        if let Some(device) = relay_file2 {
            let destination: std::net::SocketAddr = std::fs::read_to_string(&device)?
                .trim()
                .parse()
                .map_err(|e| anyhow::anyhow!("relay address: {e}"))?;
            session
                .send(&relay_offer_msg(OFFER_CID, destination, &ticket))
                .map_err(|e| anyhow::anyhow!("op 23: {e}"))?;
            println!("BROKER_RELAY {destination}");
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline {
            if session.receive().is_err() {
                break;
            }
        }
        println!("BROKER_DONE");
        Ok(())
    }))
}

async fn run_acceptor(
    port_file: &str,
    shutdown: Arc<AtomicBool>,
    finish: Arc<Mutex<Option<PeerLink>>>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    std::fs::write(port_file, format!("127.0.0.1:{port}\n"))?;
    println!("ACCEPTOR_LISTENING {port}");

    let (stream, origin_addr) = loop {
        tokio::select! {
            accepts = listener.accept() => break accepts?,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if shutdown.load(Ordering::SeqCst) {
                    println!("ACCEPTOR_CLOSED_WITHOUT_CONNECTION");
                    return Ok(());
                }
            }
        }
    };
    println!("ACCEPTOR_CONNECTION {origin_addr}");
    let mut buf = [0u8; PREAMBLE_SIZE];
    let mut stream = stream;
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("preamble did not arrive"))??;
    assert!(
        preamble_is_valid(&buf, RID_INITIATOR, OFFER_CID),
        "the preamble must satisfy the §4.6 conditions"
    );
    stream.write_all(&preamble_response(&buf)).await?;
    stream.flush().await?;
    let std = stream.into_std()?;
    let (r, w) = split(std);
    let args = PeerLinkParams {
        own_rid: RID_ACCEPTOR,
        peer_rid: RID_INITIATOR,
        own_vip: VIP_ACCEPTOR,
        peer_vip: VIP_INITIATOR,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(r, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept: {e}"))?;
    println!("ACCEPTOR_HANDSHAKE_OK");

    while !shutdown.load(Ordering::SeqCst) {
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(200), link.receive_frame()).await
        {
            println!("ACCEPTOR_FRAME {} bytes", frame.len());
            link.enqueue(frame);
        }
    }
    if let Ok(mut g) = finish.lock() {
        *g = Some(link);
    }
    Ok(())
}

async fn run_relay_acceptor(
    relay_file: &str,
    ticket: &[u8],
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    use rustmin_vpn::relay::tcp::Hello;
    let address: std::net::SocketAddr = {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(t) = std::fs::read_to_string(relay_file) {
                if !t.trim().is_empty() {
                    break t
                        .trim()
                        .parse()
                        .map_err(|e| anyhow::anyhow!("relay address: {e}"))?;
                }
            }
            if std::time::Instant::now() > deadline {
                anyhow::bail!("relay did not publish an address");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    let t = Ticket::try_from_bytes(ticket)?;
    let hello = Hello::from_ticket(&t).to_bytes();
    let mut frame = Vec::new();
    frame.extend_from_slice(&(hello.len() as u32).to_be_bytes());
    frame.extend_from_slice(&hello);

    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream.write_all(&frame).await?;
    stream.flush().await?;
    let mut head = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut head))
        .await
        .map_err(|_| anyhow::anyhow!("relay reply did not arrive"))??;
    let n = u32::from_be_bytes(head) as usize;
    let mut response = vec![0u8; n];
    stream.read_exact(&mut response).await?;
    println!(
        "ACCEPTOR_RELAY_PAIRED {:?}",
        String::from_utf8_lossy(&response)
    );

    let std = stream.into_std()?;
    let (r, w) = split(std);
    let args = PeerLinkParams {
        own_rid: RID_ACCEPTOR,
        peer_rid: RID_INITIATOR,
        own_vip: VIP_ACCEPTOR,
        peer_vip: VIP_INITIATOR,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(r, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept over the relay: {e}"))?;
    println!("ACCEPTOR_RELAY_HANDSHAKE_OK");

    while !shutdown.load(Ordering::SeqCst) {
        if let Ok(Some(frame_bytes)) =
            tokio::time::timeout(Duration::from_millis(200), link.receive_frame()).await
        {
            println!("ACCEPTOR_RELAY_FRAME {} bytes", frame_bytes.len());
            link.enqueue(frame_bytes);
        }
    }
    Ok(())
}
fn run_relay(device: &str, ticket: &[u8]) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    std::fs::write(device, listener.local_addr()?.to_string())?;
    let t = ticket.to_vec();
    std::thread::spawn(move || {
        let a = listener.accept();
        let b = listener.accept();
        let (Ok((a, _)), Ok((b, _))) = (a, b) else {
            return;
        };
        for s in [&a, &b] {
            s.set_nonblocking(false).ok();
            s.set_read_timeout(Some(Duration::from_secs(90))).ok();
        }
        let size = 4 + TEST_HELLO_SIZE;
        let mut wa = a.try_clone().unwrap();
        let mut wb = b.try_clone().unwrap();
        let Ok(ha) = read_framed(&mut wa) else {
            return;
        };
        let Ok(hb) = read_framed(&mut wb) else {
            return;
        };
        let _ = size;
        assert_eq!(&ha[ha.len() - TICKET_LEN..], &t, "ticket A");
        assert_eq!(&hb[hb.len() - TICKET_LEN..], &t, "ticket B");
        let response: Vec<u8> = {
            let mut enc = TlvEncoder::new();
            enc.int32(TAG_RELAY_KIND, 2).unwrap();
            enc.into_inner()
        };
        for w in [&mut wa, &mut wb] {
            let mut frame = Vec::new();
            frame.extend_from_slice(&(response.len() as u32).to_be_bytes());
            frame.extend_from_slice(&response);
            let _ = w.write_all(&frame);
            let _ = w.flush();
        }
        let (mut ra, mut wa) = (a.try_clone().unwrap(), a.try_clone().unwrap());
        let (mut rb, mut wb) = (b.try_clone().unwrap(), b.try_clone().unwrap());
        let forward = std::thread::spawn(move || loop {
            let mut buf = [0u8; 8192];
            match ra.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if wb.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        });
        let back = std::thread::spawn(move || loop {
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
        let _ = forward.join();
        let _ = back.join();
    });
    Ok(())
}

const TEST_HELLO_SIZE: usize = 12 + 12 + 8 + TICKET_LEN;

fn read_framed(s: &mut TcpStream) -> Result<Vec<u8>> {
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    let n = u32::from_be_bytes(head) as usize;
    let mut body_bytes = vec![0u8; n];
    s.read_exact(&mut body_bytes)?;
    Ok(body_bytes)
}

fn test_plane(
    rid: u64,
) -> (
    Arc<DataPlane>,
    Arc<rustmin_vpn::tunnel::tap::MockTapEndpoint>,
) {
    let (tap, endpoint) = rustmin_vpn::tunnel::tap::MockTap::new();
    (
        Arc::new(DataPlane::new(
            NodeAddr::new(mac_for_vip(VIP_INITIATOR), VIP_INITIATOR),
            rid,
            Arc::new(LocalTap {
                device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)),
                mtu: 1500,
            }),
        )),
        endpoint,
    )
}

fn frame(load: u8) -> Vec<u8> {
    let mut frame_bytes = Vec::new();
    frame_bytes.extend_from_slice(&mac_for_vip(VIP_ACCEPTOR));
    frame_bytes.extend_from_slice(&mac_for_vip(VIP_INITIATOR));
    frame_bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&20u16.to_be_bytes());
    ip[8] = 64;
    ip[12..16].copy_from_slice(&VIP_INITIATOR);
    ip[16..20].copy_from_slice(&VIP_ACCEPTOR);
    let ck = rustmin_vpn::ethernet::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame_bytes.extend_from_slice(&ip);
    frame_bytes.resize(60, load);
    frame_bytes
}

async fn proof(c: &Scenario) -> Result<(u64, &'static str)> {
    let ticket: &'static [u8] = Box::leak(vec![0x7e; TICKET_LEN].into_boxed_slice());
    if c.with_relay {
        run_relay(&c.path("relay_port"), ticket)?;
    }
    let broker = run_broker(c)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let finish = Arc::new(Mutex::new(None));
    let acceptor_path: &'static str = Box::leak(c.path("acceptor").into_boxed_str());
    let relay_path: &'static str = Box::leak(c.path("relay_port").into_boxed_str());
    let is_acceptor = if c.relay_only {
        tokio::spawn(run_relay_acceptor(
            relay_path,
            ticket,
            Arc::clone(&shutdown),
        ))
    } else {
        tokio::spawn(run_acceptor(
            acceptor_path,
            Arc::clone(&shutdown),
            Arc::clone(&finish),
        ))
    };

    let (plane, tap) = test_plane(RID_INITIATOR);
    let orch = Arc::new(TransportOrchestrator::new());
    let broker_address = c.read_address("broker")?;
    let port = broker_address.port();
    let ip = match broker_address.ip() {
        std::net::IpAddr::V4(v) => v.octets(),
        other => anyhow::bail!("broker ip is not ipv4: {other}"),
    };
    let target = DialTarget {
        rid: c.requested_rid,
        vip: VIP_ACCEPTOR,
        server: ip,
        port,
        own_rid: RID_INITIATOR,
        name: "node-initiator".to_string(),
        credential: CREDENTIAL.to_vec(),
        server_key_modulus: c.module.clone(),
        relay_only: c.relay_only,
        prefer_direct: false,
        is_acceptor: false,
    };

    let outbound = orch
        .connect_with_timings(&plane, target, RaceTimings::for_tests())
        .await;
    println!(
        "ORCHESTRATION {:?}",
        outbound
            .as_ref()
            .map(|(r, t)| (*r, *t))
            .map_err(|e| e.to_string())
    );
    let (rid, transport) = match outbound {
        Ok(link) => link,
        Err(e) => {
            shutdown.store(true, Ordering::SeqCst);
            let _ = is_acceptor.await;
            let b = broker
                .join()
                .map_err(|_| anyhow::anyhow!("broker thread"))?;
            println!("BROKER_END {b:?}");
            return Err(e);
        }
    };

    assert_eq!(
        rid, c.offered_rid,
        "the registered peer is the one from the offer"
    );
    assert!(
        plane.link(rid).is_some(),
        "the peer must be in the data plane"
    );
    assert_eq!(
        orch.view(rid).map(|v| v.state),
        Some(if transport == "relay" {
            AttemptState::ConnectedRelay
        } else {
            AttemptState::ConnectedDirect
        }),
        "the orchestrator state confirms the transport"
    );
    let view = plane.link(rid).expect("peer");
    assert_eq!(
        view.peer_mac,
        mac_for_vip(VIP_ACCEPTOR),
        "the peer MAC matches the offer VIP: the authenticated identity survived"
    );

    let frame_bytes = frame(0x5a);
    let delivered = plane.from_local(&frame_bytes);
    assert_eq!(
        delivered, 1,
        "the frame must be delivered to the registered peer"
    );
    let before_rx = plane.view(rid).map(|v| v.rx_bytes).unwrap_or(0);
    let _ = tap;
    let _ = before_rx;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let (tx, rx) = loop {
        if let Some(v) = plane.view(rid) {
            if v.tx_bytes >= frame_bytes.len() as u64 && v.rx_bytes >= frame_bytes.len() as u64 {
                break (v.tx_bytes, v.rx_bytes);
            }
        }
        if std::time::Instant::now() > deadline {
            let view = plane.view(rid);
            anyhow::bail!(
                "the frame did not cross the peer in both directions: {:?}",
                view.map(|v| (v.tx_bytes, v.rx_bytes))
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    println!("OUTBOUND_PROOF_OK transport={transport} tx={tx} rx={rx}");

    shutdown.store(true, Ordering::SeqCst);
    let _ = is_acceptor.await;
    let b = broker
        .join()
        .map_err(|_| anyhow::anyhow!("broker thread"))?;
    println!("BROKER_END {b:?}");
    Ok((rid, transport))
}

#[tokio::test]
async fn broker_outbound_connects_and_registers_peer() {
    let c =
        Scenario::new("tcp", false, RID_ACCEPTOR, RID_ACCEPTOR, false, false).expect("scenario");
    let (rid, transport) = proof(&c).await.expect("direct outbound path");
    assert_eq!(rid, RID_ACCEPTOR);
    assert_eq!(transport, "tcp");
}

#[tokio::test]
async fn refusing_broker_fails_with_the_real_reason() {
    let c =
        Scenario::new("refusal", true, RID_ACCEPTOR, RID_ACCEPTOR, false, false).expect("scenario");
    let e = match proof(&c).await {
        Ok(link) => panic!("the broker refusal should have failed, but it connected: {link:?}"),
        Err(e) => e,
    };
    let text = e.to_string();
    assert!(
        text.contains("(op 44)"),
        "the failure must state the real reason: {text}"
    );
    println!("FAILURE_EXPECTED {text}");
}

#[tokio::test]
async fn offer_for_another_rid_does_not_register() {
    let c =
        Scenario::new("foreign_rid", false, 960_003, RID_ACCEPTOR, false, false).expect("scenario");
    let e = match proof(&c).await {
        Ok(link) => panic!("an offer for another rid must not register: {link:?}"),
        Err(e) => e,
    };
    println!("FAILURE_EXPECTED {e}");
}

#[tokio::test]
async fn relay_only_mode_connects_through_relay() {
    let c =
        Scenario::new("so_relay", false, RID_ACCEPTOR, RID_ACCEPTOR, true, true).expect("scenario");
    let (rid, transport) = proof(&c).await.expect("relay only mode");
    assert_eq!(rid, RID_ACCEPTOR);
    assert_eq!(
        transport, "relay",
        "in relay-only mode the winner is the relay"
    );
}

fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}
