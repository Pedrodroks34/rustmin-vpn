use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::NodeAddr;
use rustmin_vpn::orchestration::{AttemptState, DialTarget, RaceTimings, TransportOrchestrator};
use rustmin_vpn::peer::direct_udp::udp_direct_accept;
use rustmin_vpn::peer::link::PeerLinkParams;
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{
    ClientOp, NewConnection, ServerOp, TcpCandidates, UdpCandidates,
};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential,
};
use rustmin_vpn::transport::enet_adapter::EnetAdapter;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RID_A: u64 = 5_600_001;
const RID_B: u64 = 5_600_002;
const VIP_A: [u8; 4] = [26, 0, 0, 1];
const VIP_B: [u8; 4] = [26, 0, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential-nat";
const PEER_SECRET: &[u8] = b"broker-secret-op11-nat";
const OFFER_CID: u64 = 0x6e61_7428_6861_7368;
const OFFER_SID: u32 = 0x2829;
const NONCE_UDP: u16 = 0x4e4d;

const VETH_CLI: &str = "natclient";
const VETH_NAT: &str = "natinner";
const VETH_OUTSIDE: &str = "natoutside";
const VETH_MIDDLE: &str = "natmiddle";
const PRIVATE_IP: &str = "10.99.8.2";
const NAT_PRIVATE_IP: &str = "10.99.8.1";
const EXTERNAL_IP: &str = "203.0.113.1";
const OUTSIDE_EXTERNAL_IP: &str = "203.0.113.2";
const DIR: &str = "target/test-output/enet_tap";

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);

fn now_file(name: &str) -> String {
    let _ = std::fs::remove_file(format!("{DIR}/{name}"));
    format!("{DIR}/{name}")
}

fn clear_files() {
    let _ = std::fs::create_dir_all(DIR);
    for name in [
        "pid_nat",
        "pid_cli",
        "nat_ready",
        "broker",
        "modulus",
        "acceptor_udp",
    ] {
        let _ = std::fs::remove_file(format!("{DIR}/{name}"));
    }
}

fn mark(name: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{DIR}/log"))?;
    writeln!(f, "{name}")
}

fn wait_for_file(name: &str, deadline: Duration) -> Result<String> {
    let finish = Instant::now() + deadline;
    loop {
        match std::fs::read_to_string(format!("{DIR}/{name}")) {
            // The writer creates the file before it fills it. Only the signals `ready` are empty on purpose.
            Ok(t) if t.trim().is_empty() && !name.contains("ready") => {}
            Ok(t) => return Ok(t.trim().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow::anyhow!("{name}: {e}")),
        }
        if Instant::now() > finish {
            anyhow::bail!("{name} did not appear within {:?}", deadline);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn has_privilege() -> bool {
    let probe = format!("radps{}", std::process::id() % 100_000);
    let opening = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map(|rt| rt.block_on(async { rustmin_vpn::tunnel::tap::LinuxTap::open(&probe).is_ok() }));
    if let Ok(true) = opening {
        let _ = Command::new("ip").args(["link", "del", &probe]).output();
        return true;
    }
    false
}

fn msg_login_complete(server_id: u32) -> Vec<u8> {
    let mut msg = TlvEncoder::new();
    msg.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    msg.int64(TAG_RID, RID_A).unwrap();
    msg.int32(TAG_SERVER_ID, server_id).unwrap();
    msg.into_inner()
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

fn run_broker(
    listen_socket: TcpListener,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    acceptor_udp: std::net::SocketAddr,
) -> std::thread::JoinHandle<Result<()>> {
    std::thread::spawn(move || -> Result<()> {
        let private_key = PrivateKey::from_rsa(rsa);
        let (stream, _origin) = listen_socket.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(Duration::from_secs(60)))?;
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
        let mut session: SecureSession<TcpStream, TcpStream> = accepts.session;

        let login = session
            .receive()
            .map_err(|e| anyhow::anyhow!("login: {e}"))?;
        assert_eq!(client_opcode(&login), Some(ClientOp::Login as u32));
        let request =
            login_target_rid(&login).ok_or_else(|| anyhow::anyhow!("login without target_rid"))?;
        assert_eq!(
            request, RID_B,
            "the login target must be the requested peer"
        );
        session.send(&msg_login_complete(OFFER_SID))?;
        let offer = NewConnection {
            cid: OFFER_CID,
            rid: RID_B,
            secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
        };
        session.send(&offer.as_bytes())?;
        println!("BROKER_OFFER");

        let mut op29_sent = false;
        while let Ok(msg) = session.receive() {
            match client_opcode(&msg) {
                Some(op) if op == ClientOp::TcpCandidates as u32 => {
                    let empty = TcpCandidates {
                        cid: OFFER_CID,
                        candidates: Vec::new(),
                    };
                    session.send(&empty.as_bytes())?;
                    println!("BROKER_WITHOUT_TCP");
                }
                Some(op) if op == ClientOp::UdpCandidates as u32 => {
                    if !op29_sent {
                        let response = UdpCandidates {
                            cid: OFFER_CID,
                            candidates: vec![acceptor_udp],
                            nonce: Some(NONCE_UDP),
                        };
                        session.send(&response.as_bytes())?;
                        op29_sent = true;
                        println!("BROKER_OP29 {acceptor_udp}");
                    }
                }
                Some(op) if op == ClientOp::RelayRequest as u32 => {
                    println!("BROKER_OP22_IGNORED");
                }
                _ => {}
            }
        }
        Ok(())
    })
}

async fn run_acceptor(shutdown: Arc<AtomicBool>) -> Result<()> {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    let address: std::net::SocketAddr = format!("0.0.0.0:{port}").parse()?;
    let public: std::net::SocketAddr = format!("{OUTSIDE_EXTERNAL_IP}:{port}").parse()?;
    std::fs::write(now_file("acceptor_udp"), public.to_string())?;

    let name = format!("radt{}", std::process::id() % 100_000);
    let tap = rustmin_vpn::tunnel::tap::LinuxTap::open(&name)?;
    configure_tap(&name, VIP_B).await;
    let local_node = NodeAddr::new(rustmin_vpn::ethernet::mac_for_vip(VIP_B), VIP_B);
    let tap_local = Arc::new(LocalTap {
        device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Linux(tap)),
        mtu: 1500,
    });
    let plane = Arc::new(DataPlane::new(local_node, RID_B, tap_local));
    println!("ACCEPTOR_TAP {name} port={port}");
    let _ = mark("ACCEPTOR_TAP");

    let channel = udp_direct_accept(address, 0, 0, 0, NONCE_UDP)
        .await
        .map_err(|e| anyhow::anyhow!("udp_direct_accept: {e}"))?;
    println!("ACCEPTOR_ENET");
    let _ = mark("ACCEPTOR_ENET");
    let (l, w) = EnetAdapter::new(channel).split();
    let args = PeerLinkParams {
        own_rid: RID_B,
        peer_rid: RID_A,
        own_vip: VIP_B,
        peer_vip: VIP_A,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let rid = plane
        .accept_link(l, w, RID_A, VIP_A, args.secret.clone())
        .await
        .map_err(|e| anyhow::anyhow!("accept peer: {e}"))?;
    println!("ACCEPTOR_SH rid={rid}");
    let _ = mark("ACCEPTOR_SH");
    let connected = Arc::new(AtomicBool::new(true));
    let reader = plane.clone().spawn_tap_reader(connected);

    let deadline = Instant::now() + Duration::from_secs(90);
    while !shutdown.load(Ordering::SeqCst) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if plane.link(rid).map(|v| v.dead).unwrap_or(true) {
            println!("ACCEPTOR_PEER_DEAD");
            break;
        }
    }
    let counters = plane.counters();
    println!(
        "ACCEPTOR_MEASURED read={} written={} dispatched={}",
        counters.frames_read.load(Ordering::SeqCst),
        counters.frames_written.load(Ordering::SeqCst),
        counters.frames_dispatched.load(Ordering::SeqCst),
    );
    drop(reader);
    plane.close();
    println!("ACCEPTOR_DONE");
    let _ = mark("ACCEPTOR_DONE");
    Ok(())
}

async fn configure_tap(name: &str, vip: [u8; 4]) {
    let ip = ip_format(vip);
    let mac = rustmin_vpn::ethernet::mac_for_vip(vip)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    for args in [
        vec!["link", "set", name, "mtu", "1500"],
        vec!["link", "set", name, "address", &mac],
        vec!["addr", "add", &format!("{ip}/8"), "dev", name],
        vec!["link", "set", name, "up"],
    ] {
        let _ = Command::new("ip").args(&args).output();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
}

fn ip_format(vip: [u8; 4]) -> String {
    vip.iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn child_nat() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        wait_for_link(VETH_NAT).await;
        wait_for_link(VETH_OUTSIDE).await;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", VETH_NAT, "up"],
            vec![
                "addr",
                "add",
                &format!("{NAT_PRIVATE_IP}/24"),
                "dev",
                VETH_NAT,
            ],
            vec!["link", "set", VETH_OUTSIDE, "up"],
            vec![
                "addr",
                "add",
                &format!("{EXTERNAL_IP}/24"),
                "dev",
                VETH_OUTSIDE,
            ],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        let _ = Command::new("sysctl")
            .args(["-w", "net.ipv4.ip_forward=1"])
            .output();
        let _ = Command::new("iptables")
            .args([
                "-t",
                "nat",
                "-A",
                "POSTROUTING",
                "-o",
                VETH_OUTSIDE,
                "-j",
                "MASQUERADE",
            ])
            .output();
        let _ = Command::new("iptables")
            .args([
                "-A",
                "FORWARD",
                "-i",
                VETH_NAT,
                "-o",
                VETH_OUTSIDE,
                "-j",
                "ACCEPT",
            ])
            .output();
        let _ = Command::new("iptables")
            .args([
                "-A",
                "FORWARD",
                "-i",
                VETH_OUTSIDE,
                "-o",
                VETH_NAT,
                "-m",
                "state",
                "--state",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ])
            .output();
        println!("ENET_TAP_READY");
        let _ = std::fs::write(now_file("nat_ready"), "");
        let eof = format!("{DIR}/end");
        let deadline = Instant::now() + Duration::from_secs(150);
        while Instant::now() < deadline {
            if std::path::Path::new(&eof).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        println!("ENET_TAP_END");
    });
}

fn child_cli() -> Result<()> {
    let module =
        std::fs::read(format!("{DIR}/modulus")).map_err(|e| anyhow::anyhow!("modulus: {e}"))?;
    let broker: std::net::SocketAddr = std::fs::read_to_string(format!("{DIR}/broker"))
        .map_err(|e| anyhow::anyhow!("broker: {e}"))?
        .trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("broker address: {e}"))?;
    let veth = std::env::var("ENET_TAP_VETH").unwrap_or_else(|_| VETH_CLI.to_string());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");
    let initiator = async move {
        wait_for_link(&veth).await;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", &veth, "up"],
            vec!["addr", "add", &format!("{PRIVATE_IP}/24"), "dev", &veth],
            vec!["route", "add", "default", "via", NAT_PRIVATE_IP],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let name = format!("radt{}", std::process::id() % 100_000);
        let tap = rustmin_vpn::tunnel::tap::LinuxTap::open(&name)
            .map_err(|e| anyhow::anyhow!("TAP {name}: {e}"))?;
        configure_tap(&name, VIP_A).await;
        let local_node = NodeAddr::new(rustmin_vpn::ethernet::mac_for_vip(VIP_A), VIP_A);
        let plane = Arc::new(DataPlane::new(
            local_node,
            RID_A,
            Arc::new(LocalTap {
                device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Linux(tap)),
                mtu: 1500,
            }),
        ));
        println!("CLI_TAP {name}");

        let orch = Arc::new(TransportOrchestrator::new());
        let target = DialTarget {
            rid: RID_B,
            vip: VIP_B,
            server: [203, 0, 113, 2],
            port: broker.port(),
            own_rid: RID_A,
            name: "initiator-node-nat".to_string(),
            credential: CREDENTIAL.to_vec(),
            server_key_modulus: module,
            relay_only: false,
            prefer_direct: false,
            is_acceptor: false,
        };
        let outbound = orch
            .connect_with_timings(&plane, target, RaceTimings::for_tests())
            .await;
        let (rid, transport) = match outbound {
            Ok(p) => p,
            Err(e) => {
                eprintln!("CLI_NEGOTIATION_FAILED {e}");
                std::process::exit(1);
            }
        };
        println!("CLI_NEGOTIATION rid={rid} transport={transport}");
        assert_eq!(transport, "enet", "the winning transport must be ENET");
        assert_eq!(
            orch.view(rid).map(|v| v.state),
            Some(AttemptState::ConnectedEnet),
            "the orchestrator state confirms ENET"
        );
        let view = plane.link(rid).expect("peer in the data plane");
        assert_eq!(
            view.peer_mac,
            rustmin_vpn::ethernet::mac_for_vip(VIP_B),
            "the peer MAC matches the acceptor VIP"
        );

        let connected = Arc::new(AtomicBool::new(true));
        let reader = plane.clone().spawn_tap_reader(connected);

        let pcap = format!("{DIR}/tap_ping.log");
        let _ = std::fs::remove_file(&pcap);
        let dump = Command::new("tcpdump")
            .args(["-i", &name, "-nn", "-l", "-c", "40"])
            .stdout(std::fs::File::create(&pcap).expect("file of tcpdump"))
            .stderr(Stdio::null())
            .spawn();
        tokio::time::sleep(Duration::from_millis(400)).await;

        let target_ping = ip_format(VIP_B);
        let ping_output = Command::new("ping")
            .args(["-c", "5", "-W", "5", "-i", "0.4", &target_ping])
            .output()
            .expect("ping");
        let text = String::from_utf8_lossy(&ping_output.stdout).to_string();
        println!("CLI_PING_STATUS={:?}", ping_output.status.code());
        println!("{text}");
        let counters = plane.counters();
        let read = counters.frames_read.load(Ordering::SeqCst);
        let written = counters.frames_written.load(Ordering::SeqCst);
        let dispatched = counters.frames_dispatched.load(Ordering::SeqCst);
        println!("CLI_MEASURED read={read} written={written} dispatched={dispatched}");
        if let Ok(mut d) = dump {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = d.kill();
            let _ = d.wait();
        }
        if let Ok(t) = std::fs::read_to_string(&pcap) {
            println!("CLI_TAP_DUMP\n{t}");
        }
        println!(
            "CLI_NEIGH {:?}",
            Command::new("ip")
                .args(["neigh", "show", "dev", &name])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        );
        drop(reader);
        plane.close();
        if !ping_output.status.success() {
            eprintln!("CLI_PING_FAILED\n{text}");
            std::process::exit(2);
        }
        assert!(read > 0, "the TAP reader read no frame");
        assert!(dispatched > 0, "no frame was dispatched to the peer");
        assert!(written > 0, "no frame came back to the local TAP");
        println!("PROOF_NAT_ENET_OK transport={transport} rid={rid}");
        println!("CLI_DONE");
        Ok::<(), anyhow::Error>(())
    };
    rt.block_on(initiator)
}

async fn wait_for_link(veth: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let ok = Command::new("ip")
            .args(["link", "show", veth])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("veth {veth} did not appear in the namespace within 20 s");
}

fn spawn_ns(exe: &std::path::Path, role: &str, pid_file: &str) -> Result<std::process::Child> {
    let script = format!(
        "echo $$ > {pid}; exec {exe} --nocapture --exact udp_enet_path_through_nat_with_real_tap --test-threads=1",
        pid = pid_file,
        exe = exe.display(),
    );
    Ok(Command::new("unshare")
        .args(["--net", "--fork", "bash", "-c", &script])
        .env("ENET_TAP_ROLE", role)
        .env("ENET_TAP_VETH", VETH_CLI)
        .stdout(if role == "nat" {
            Stdio::inherit()
        } else {
            Stdio::piped()
        })
        .stderr(Stdio::inherit())
        .spawn()?)
}

fn wait_for_pid(file: &str) -> Result<u32> {
    let text = wait_for_file(file, Duration::from_secs(20))?;
    text.parse::<u32>()
        .map_err(|e| anyhow::anyhow!("invalid pid ({text}): {e}"))
}

#[test]
fn udp_enet_path_through_nat_with_real_tap() {
    if std::env::var("ENET_TAP_ROLE").is_ok() {
        if !has_privilege() {
            println!("ENET_TAP SKIPPED: without CAP_NET_ADMIN");
            return;
        }
        match std::env::var("ENET_TAP_ROLE").unwrap().as_str() {
            "nat" => child_nat(),
            "cli" => {
                if let Err(e) = child_cli() {
                    eprintln!("ENET_TAP_CLI_FAILED {e}");
                    std::process::exit(1);
                }
                std::process::exit(0);
            }
            _ => {}
        }
        return;
    }
    if !has_privilege() {
        eprintln!("ENET_TAP SKIPPED: without CAP_NET_ADMIN (run as root)");
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("proof runtime");
    if let Err(e) = rt.block_on(nat_proof()) {
        let _ = std::fs::write(format!("{DIR}/end"), "");
        for link in ["natmiddle", "natinner", "natclient", "natoutside"] {
            let _ = Command::new("ip").args(["link", "del", link]).output();
        }
        panic!("the NAT/ENET proof failed: {e}");
    }
}

async fn nat_proof() -> Result<()> {
    let exe = std::env::current_exe().expect("current_exe");
    clear_files();
    for link in [VETH_CLI, VETH_NAT, VETH_OUTSIDE, VETH_MIDDLE] {
        let _ = Command::new("ip").args(["link", "del", link]).output();
    }
    let v1 = Command::new("ip")
        .args([
            "link", "add", VETH_CLI, "type", "veth", "peer", "name", VETH_NAT,
        ])
        .output()
        .expect("create the client veth");
    if !v1.status.success() {
        eprintln!(
            "PARENT create {VETH_CLI}: {}",
            String::from_utf8_lossy(&v1.stderr).trim()
        );
    }
    let v2 = Command::new("ip")
        .args([
            "link",
            "add",
            VETH_OUTSIDE,
            "type",
            "veth",
            "peer",
            "name",
            VETH_MIDDLE,
        ])
        .output()
        .expect("create the outside veth");
    if !v2.status.success() {
        eprintln!(
            "PARENT create {VETH_OUTSIDE}: {}",
            String::from_utf8_lossy(&v2.stderr).trim()
        );
    }

    let nat = spawn_ns(&exe, "nat", &format!("{DIR}/pid_nat"))?;
    let pid_nat = wait_for_pid("pid_nat")?;
    for (veth_end, pid) in [(VETH_NAT, pid_nat), (VETH_OUTSIDE, pid_nat)] {
        let moved = Command::new("ip")
            .args(["link", "set", veth_end, "netns", &pid.to_string()])
            .output()
            .expect("move veth");
        if !moved.status.success() {
            eprintln!(
                "PARENT move {veth_end}: {}",
                String::from_utf8_lossy(&moved.stderr).trim()
            );
        }
    }
    wait_for_file("nat_ready", Duration::from_secs(20))?;
    println!("PARENT nat ready");

    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "set", VETH_MIDDLE, "up"],
        vec![
            "addr",
            "add",
            &format!("{OUTSIDE_EXTERNAL_IP}/24"),
            "dev",
            VETH_MIDDLE,
        ],
    ] {
        let out = Command::new("ip").args(&args).output();
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => eprintln!(
                "PARENT ip {:?} failed: {}",
                args,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("PARENT ip {:?} did not run: {e}", args),
        }
    }
    let ns = Command::new("ip")
        .args(["netns", "identify", &std::process::id().to_string()])
        .output();
    println!(
        "PARENT_NETNS {:?}",
        ns.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    );

    let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
    std::fs::write(now_file("modulus"), rsa.n().to_vec())?;
    let listen_socket = TcpListener::bind(format!("{OUTSIDE_EXTERNAL_IP}:0"))?;
    let broker_addr = listen_socket.local_addr()?;
    std::fs::write(now_file("broker"), broker_addr.to_string())?;
    println!("PARENT broker at {broker_addr}");

    let shutdown = Arc::new(AtomicBool::new(false));
    let is_acceptor = tokio::spawn(run_acceptor(Arc::clone(&shutdown)));
    let acceptor_udp: std::net::SocketAddr =
        wait_for_file("acceptor_udp", Duration::from_secs(20))?
            .parse()
            .map_err(|e| anyhow::anyhow!("acceptor address: {e}"))?;
    println!("PARENT acceptor UDP at {acceptor_udp}");
    let broker = run_broker(listen_socket, rsa, acceptor_udp);

    let cli = spawn_ns(&exe, "cli", &format!("{DIR}/pid_cli"))?;
    let pid_cli = wait_for_pid("pid_cli")?;
    let moved = Command::new("ip")
        .args(["link", "set", VETH_CLI, "netns", &pid_cli.to_string()])
        .output()
        .expect("move the veth of the client");
    assert!(moved.status.success(), "move {VETH_CLI}: {}", moved.status);
    println!("PARENT dialer started pid={pid_cli}");

    let cli_output = tokio::task::spawn_blocking(move || cli.wait_with_output()).await??;
    let text = String::from_utf8_lossy(&cli_output.stdout).to_string();
    println!("--- child cli ---\n{text}");
    shutdown.store(true, Ordering::SeqCst);
    let _ = is_acceptor.await;
    let b = broker
        .join()
        .map_err(|_| anyhow::anyhow!("broker thread"))?;
    println!("BROKER_END {b:?}");

    let _ = std::fs::write(format!("{DIR}/end"), "");
    let mut nat = nat;
    let _ = nat.wait();
    let _ = std::fs::remove_file(format!("{DIR}/end"));

    let log_text = std::fs::read_to_string(format!("{DIR}/log")).unwrap_or_default();
    for mark in [
        "ACCEPTOR_TAP",
        "ACCEPTOR_ENET",
        "ACCEPTOR_SH",
        "ACCEPTOR_DONE",
    ] {
        assert!(log_text.contains(mark), "missing {mark} in the shared log");
    }
    for mark in ["CLI_TAP", "CLI_NEGOTIATION", "PROOF_NAT_ENET_OK"] {
        assert!(
            text.contains(mark),
            "missing {mark} in the initiator output"
        );
    }
    assert!(
        text.contains("transport=enet"),
        "the winning transport must be ENET: {text}"
    );
    assert!(
        text.contains("5 packets transmitted, 5 received"),
        "the ping must have completed in both directions: {text}"
    );
    for link in [VETH_MIDDLE, VETH_NAT, VETH_CLI, VETH_OUTSIDE] {
        let _ = Command::new("ip").args(["link", "del", link]).output();
    }
    println!("PROOF_NAT_DONE");
    Ok(())
}
