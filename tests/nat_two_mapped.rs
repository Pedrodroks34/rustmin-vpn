use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::{mac_for_vip, NodeAddr};
use rustmin_vpn::nat::ues::{TestServer, BASE_PORT, PORT_COUNT};
use rustmin_vpn::orchestration::open_broker_session;
use rustmin_vpn::orchestration::{DialTarget, RaceTimings};
use rustmin_vpn::peer::direct_udp::{random_nonce, PunchRole, UdpAttempt, RENDEZVOUS_WINDOW};
use rustmin_vpn::peer::link::PeerLinkParams;
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{ClientOp, MappedEndpoint, ServerOp};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential,
};
use rustmin_vpn::transport::enet_adapter::EnetAdapter;
use rustmin_vpn::transport::ChannelConfig;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RID_A: u64 = 5_800_001;
const RID_B: u64 = 5_800_002;
const VIP_A: [u8; 4] = [26, 20, 0, 1];
const VIP_B: [u8; 4] = [26, 20, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential-2nat";
const PEER_SECRET: &[u8] = b"broker-secret-op11-2nat";
const CID_A: u64 = 0x646f_6973_6e61_7401;
const CID_B: u64 = 0x646f_6973_6e61_7402;
const OFFER_SID: u32 = 0x3031;

const VETH_CLI_A: &str = "nataclient";
const VETH_INT_A: &str = "natainner";
const VETH_EXT_A: &str = "nataouter";
const VETH_OUTSIDE_A: &str = "nataoutside";
const VETH_CLI_B: &str = "natbclient";
const VETH_INT_B: &str = "natbinner";
const VETH_EXT_B: &str = "natbouter";
const VETH_OUTSIDE_B: &str = "natboutside";
const IP_PRIV_A: &str = "10.30.1.2";
const IP_PRIV_NAT_A: &str = "10.30.1.1";
const IP_EXT_A: &str = "198.51.100.1";
const IP_EXT_OUTSIDE_A: &str = "198.51.100.2";
const IP_PRIV_B: &str = "10.30.2.2";
const IP_PRIV_NAT_B: &str = "10.30.2.1";
const IP_EXT_B: &str = "192.0.2.1";
const IP_EXT_OUTSIDE_B: &str = "192.0.2.2";
const DIR: &str = "target/test-output/two_mapped";

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);
const TAG_HOSTS_UES: TlvTag = TlvTag(0x0000_1340);
const TAG_HOST_UES: TlvTag = TlvTag(0x0e00_036c);

fn ues_hosts() -> Vec<[u8; 4]> {
    vec![
        IP_EXT_OUTSIDE_A
            .parse::<std::net::Ipv4Addr>()
            .unwrap()
            .octets(),
        IP_EXT_OUTSIDE_B
            .parse::<std::net::Ipv4Addr>()
            .unwrap()
            .octets(),
    ]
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

fn clear_files() {
    let _ = std::fs::create_dir_all(DIR);
    for name in [
        "pid_nat_a",
        "pid_nat_b",
        "pid_cli_a",
        "pid_cli_b",
        "broker_a",
        "broker_b",
        "ues",
        "ready_nat_a",
        "ready_nat_b",
        "log_text",
        "end",
    ] {
        let _ = std::fs::remove_file(format!("{DIR}/{name}"));
    }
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
            anyhow::bail!("{name} did not appear within {deadline:?}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_for_pid(name: &str) -> Result<u32> {
    wait_for_file(name, Duration::from_secs(20))?
        .parse::<u32>()
        .map_err(|e| anyhow::anyhow!("invalid pid ({name}): {e}"))
}

#[derive(Default)]
struct Alternation {
    a: Option<(std::net::SocketAddr, u16)>,
    b: Option<(std::net::SocketAddr, u16)>,
}

fn msg_login_complete(server_id: u32, ues: &[[u8; 4]]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    enc.int64(TAG_RID, RID_A).unwrap();
    enc.int32(TAG_SERVER_ID, server_id).unwrap();
    if !ues.is_empty() {
        enc.open(TAG_HOSTS_UES).unwrap();
        for h in ues {
            let text = h
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(".");
            enc.asciiz(TAG_HOST_UES, &text).unwrap();
        }
        enc.close().unwrap();
    }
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

fn read_mapped_announcement(msg: &TlvMessage) -> Result<(std::net::SocketAddr, Option<u16>)> {
    use rustmin_vpn::protocol::control::{
        TAG_MAPPED_ENDPOINT, TAG_MAPPED_IP, TAG_MAPPED_PORT, TAG_NONCE,
    };
    let internal = msg
        .get_buffer(TAG_MAPPED_ENDPOINT)
        .ok_or_else(|| anyhow::anyhow!("op 3 without an endpoint container"))?;
    let internal = TlvMessage::parse(internal)?;
    let text = internal
        .get(TAG_MAPPED_IP)
        .and_then(|r| {
            let bytes = r.as_bytes();
            if bytes.is_empty() {
                return None;
            }
            if bytes.len() % 2 == 0 {
                let units: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|p| u16::from_be_bytes([p[0], p[1]]))
                    .collect();
                if let Ok(t) = String::from_utf16(&units) {
                    let t = t.trim_end_matches('\u{1}');
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
            }
            std::str::from_utf8(bytes)
                .ok()
                .map(|s| s.trim_end_matches('\0').to_string())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| anyhow::anyhow!("op 3 without IP"))?;
    let ip = text
        .parse::<std::net::Ipv4Addr>()
        .map_err(|e| anyhow::anyhow!("op 3 with an invalid IP ({text}): {e}"))?;
    let port = internal
        .get_u32(TAG_MAPPED_PORT)
        .ok_or_else(|| anyhow::anyhow!("op 3 without a port"))? as u16;
    let nonce = internal
        .get_u32(TAG_NONCE)
        .filter(|v| (1..=u16::MAX as u32).contains(v))
        .map(|v| v as u16);
    Ok((
        std::net::SocketAddr::new(std::net::IpAddr::V4(ip), port),
        nonce,
    ))
}

fn run_broker_session(
    listen_socket: TcpListener,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    cid: u64,
    offered_rid: u64,
    is_a: bool,
    alternation: Arc<Mutex<Alternation>>,
) -> std::thread::JoinHandle<Result<()>> {
    std::thread::spawn(move || -> Result<()> {
        let private_key = PrivateKey::from_rsa(rsa);
        let (stream, _origin) = listen_socket.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(120)))?;
        stream.set_write_timeout(Some(Duration::from_secs(120)))?;
        let (r, w) = split(stream.try_clone()?);
        let clock = stream;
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
            request, offered_rid,
            "the login target must be the requested peer"
        );
        session.send(&msg_login_complete(OFFER_SID, &ues_hosts()))?;
        let offer = rustmin_vpn::protocol::control::NewConnection {
            cid,
            rid: offered_rid,
            secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
        };
        session.send(&offer.as_bytes())?;
        println!("BROKER_OFFER cid={cid:x} rid={offered_rid}");
        let _ = clock.set_read_timeout(Some(Duration::from_millis(250)));
        let mut op7_sent = false;
        loop {
            match session.receive() {
                Ok(msg) => match client_opcode(&msg) {
                    Some(op) if op == ClientOp::TcpCandidates as u32 => {
                        let empty = rustmin_vpn::protocol::control::TcpCandidates {
                            cid,
                            candidates: Vec::new(),
                        };
                        session.send(&empty.as_bytes())?;
                    }
                    Some(op) if op == ClientOp::UdpCandidates as u32 => {
                        let empty = rustmin_vpn::protocol::control::UdpCandidates {
                            cid,
                            candidates: Vec::new(),
                            nonce: None,
                        };
                        session.send(&empty.as_bytes())?;
                        println!("BROKER_OP29_WITHOUT_CANDIDATES cid={cid:x}");
                    }
                    Some(op) if op == ClientOp::MappedEndpoint as u32 => {
                        let msg_tlv = TlvMessage::parse(&msg)?;
                        let (endpoint, nonce) = read_mapped_announcement(&msg_tlv)?;
                        let another = {
                            let mut g = alternation.lock().unwrap_or_else(|e| e.into_inner());
                            if is_a {
                                g.a = Some((endpoint, nonce.unwrap_or(0)));
                            } else {
                                g.b = Some((endpoint, nonce.unwrap_or(0)));
                            }
                            println!("BROKER_MAP_{} {endpoint}", if is_a { "A" } else { "B" });
                            if is_a {
                                g.b
                            } else {
                                g.a
                            }
                        };
                        println!(
                            "BROKER_OP3 cid={cid:x} endpoint={endpoint} nonce={nonce:?} other={another:?}"
                        );
                        if !op7_sent {
                            if let Some((other_endpoint, other_nonce)) = another {
                                let op7 = MappedEndpoint {
                                    cid,
                                    endpoint: other_endpoint,
                                    nonce: (other_nonce != 0).then_some(other_nonce),
                                };
                                session.send(&op7.as_bytes())?;
                                op7_sent = true;
                                println!(
                                    "BROKER_OP7 cid={cid:x} endpoint={other_endpoint} nonce={other_nonce}"
                                );
                            }
                        }
                    }
                    Some(op) if op == ClientOp::RelayRequest as u32 => {}
                    _ => {}
                },
                Err(e) => {
                    let text = e.to_string();
                    let wait = text.contains("temporarily unavailable")
                        || text.contains("WouldBlock")
                        || text.contains("unavailable")
                        || text.contains("timed out")
                        || text.contains("Resource temporarily unavailable");
                    if !wait {
                        break;
                    }
                    if !op7_sent {
                        let another = {
                            let g = alternation.lock().unwrap_or_else(|e| e.into_inner());
                            if is_a {
                                g.b
                            } else {
                                g.a
                            }
                        };
                        if let Some((other_endpoint, other_nonce)) = another {
                            let op7 = MappedEndpoint {
                                cid,
                                endpoint: other_endpoint,
                                nonce: (other_nonce != 0).then_some(other_nonce),
                            };
                            session.send(&op7.as_bytes())?;
                            op7_sent = true;
                            println!(
                                "BROKER_OP7_RELAYED cid={cid:x} endpoint={other_endpoint} nonce={other_nonce}"
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    })
}

fn child_nat(side: char) -> Result<()> {
    let (int, ext, ip_int, ip_ext) = if side == 'a' {
        (VETH_INT_A, VETH_EXT_A, IP_PRIV_NAT_A, IP_EXT_A)
    } else {
        (VETH_INT_B, VETH_EXT_B, IP_PRIV_NAT_B, IP_EXT_B)
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        wait_for_link(int).await;
        wait_for_link(ext).await;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", int, "up"],
            vec!["addr", "add", &format!("{ip_int}/24"), "dev", int],
            vec!["link", "set", ext, "up"],
            vec!["addr", "add", &format!("{ip_ext}/24"), "dev", ext],
            vec![
                "route",
                "add",
                "default",
                "via",
                if side == 'a' {
                    IP_EXT_OUTSIDE_A
                } else {
                    IP_EXT_OUTSIDE_B
                },
            ],
        ] {
            let out = Command::new("ip").args(&args).output();
            if let Ok(ref o) = out {
                if !o.status.success() {
                    eprintln!(
                        "NAT ip {:?} failed: {}",
                        args,
                        String::from_utf8_lossy(&o.stderr).trim()
                    );
                }
            }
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
                ext,
                "-j",
                "MASQUERADE",
            ])
            .output();
        let _ = Command::new("iptables")
            .args(["-A", "FORWARD", "-i", int, "-o", ext, "-j", "ACCEPT"])
            .output();
        let _ = Command::new("iptables")
            .args([
                "-A",
                "FORWARD",
                "-i",
                ext,
                "-o",
                int,
                "-m",
                "state",
                "--state",
                "RELATED,ESTABLISHED",
                "-j",
                "ACCEPT",
            ])
            .output();
        let _ = Command::new("iptables")
            .args([
                "-A",
                "FORWARD",
                "-i",
                ext,
                "-o",
                int,
                "-m",
                "conntrack",
                "--ctstate",
                "DNAT",
                "-j",
                "ACCEPT",
            ])
            .output();
        // A router drops what nobody asked for. Without this rule the first punch of the other
        // side takes the port in the connection table, and the own client leaves by another one.
        let dropped = Command::new("iptables")
            .args(["-A", "INPUT", "-i", ext, "-p", "udp", "-j", "DROP"])
            .output();
        assert!(
            dropped.is_ok_and(|o| o.status.success()),
            "the simulated router needs its drop rule"
        );
        println!("NAT{side}_RULES");
        for rule in [
            format!("-t nat -A POSTROUTING -o {ext} -j MASQUERADE"),
            format!("-A FORWARD -i {int} -o {ext} -j ACCEPT"),
        ] {
            let mut args = vec!["-C".to_string()];
            args.extend(rule.split(' ').map(|s| s.to_string()));
            let _ = args;
        }
        println!("NAT{side}_READY");
        let f = format!("{DIR}/ready_nat_{side}");
        let _ = std::fs::write(f, "");
        let end_file = format!("{DIR}/end");
        let deadline = Instant::now() + Duration::from_secs(600);
        while Instant::now() < deadline && !std::path::Path::new(&end_file).exists() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        println!("NAT{side}_END");
    });
    Ok(())
}

fn child_cli_a() -> Result<()> {
    let module =
        std::fs::read(format!("{DIR}/modulus")).map_err(|e| anyhow::anyhow!("modulus: {e}"))?;
    let broker: std::net::SocketAddr = std::fs::read_to_string(format!("{DIR}/broker_a"))
        .map_err(|e| anyhow::anyhow!("broker: {e}"))?
        .trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("broker address: {e}"))?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        wait_for_link(VETH_CLI_A).await;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", VETH_CLI_A, "up"],
            vec!["addr", "add", &format!("{IP_PRIV_A}/24"), "dev", VETH_CLI_A],
            vec!["route", "add", "default", "via", IP_PRIV_NAT_A],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let name = format!("radt{}", std::process::id() % 100_000);
        let tap = rustmin_vpn::tunnel::tap::LinuxTap::open(&name)
            .map_err(|e| anyhow::anyhow!("TAP {name}: {e}"))?;
        configure_tap(&name, VIP_A).await;
        let plane = Arc::new(DataPlane::new(
            NodeAddr::new(mac_for_vip(VIP_A), VIP_A),
            RID_A,
            Arc::new(LocalTap {
                device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Linux(tap)),
                mtu: 1500,
            }),
        ));
        println!("CLI_A_TAP {name}");

        let orch = Arc::new(rustmin_vpn::orchestration::TransportOrchestrator::new());
        let target = DialTarget {
            rid: RID_B,
            vip: VIP_B,
            server: match broker.ip() {
                std::net::IpAddr::V4(v) => v.octets(),
                other => anyhow::bail!("broker ip is not ipv4: {other}"),
            },
            port: broker.port(),
            own_rid: RID_A,
            name: "initiator-2nat".to_string(),
            credential: CREDENTIAL.to_vec(),
            server_key_modulus: module,
            relay_only: false,
            prefer_direct: false,
            is_acceptor: false,
        };
        let outbound = orch
            .connect_with_timings(&plane, target, RaceTimings::for_tests())
            .await;
        let (rid, transport) = outbound.map_err(|e| anyhow::anyhow!("negotiation: {e}"))?;
        let view = plane.link(rid).expect("peer in the data plane");
        assert_eq!(transport, "enet", "the mapped path won over ENET");
        assert_eq!(
            view.peer_mac,
            mac_for_vip(VIP_B),
            "the MAC of the peer is the one of the VIP of B"
        );
        println!("CLI_A_NEGOTIATION rid={rid} transport={transport}");

        let connected = Arc::new(AtomicBool::new(true));
        let reader = plane.clone().spawn_tap_reader(connected);
        let target_ping = ip_format(VIP_B);
        let ping_output = Command::new("ping")
            .args(["-c", "5", "-W", "5", "-i", "0.4", &target_ping])
            .output()
            .expect("ping");
        let text = String::from_utf8_lossy(&ping_output.stdout).to_string();
        println!("CLI_A_PING_STATUS={:?}", ping_output.status.code());
        println!("{text}");
        let counters = plane.counters();
        println!(
            "CLI_A_MEASURED read={} written={} dispatched={}",
            counters.frames_read.load(Ordering::SeqCst),
            counters.frames_written.load(Ordering::SeqCst),
            counters.frames_dispatched.load(Ordering::SeqCst),
        );
        drop(reader);
        plane.close();
        if !ping_output.status.success() {
            eprintln!("CLI_A_PING_FAILED\n{text}");
            std::process::exit(2);
        }
        assert!(counters.frames_dispatched.load(Ordering::SeqCst) > 0);
        println!("PROOF_TWO_NAT_OK transport={transport} rid={rid}");
        println!("CLI_A_DONE");
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

fn child_cli_b() -> Result<()> {
    let module =
        std::fs::read(format!("{DIR}/modulus")).map_err(|e| anyhow::anyhow!("modulus: {e}"))?;
    let broker: std::net::SocketAddr = std::fs::read_to_string(format!("{DIR}/broker_b"))
        .map_err(|e| anyhow::anyhow!("broker: {e}"))?
        .trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("broker address: {e}"))?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        wait_for_link(VETH_CLI_B).await;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", VETH_CLI_B, "up"],
            vec!["addr", "add", &format!("{IP_PRIV_B}/24"), "dev", VETH_CLI_B],
            vec!["route", "add", "default", "via", IP_PRIV_NAT_B],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let name = format!("radt{}", std::process::id() % 100_000);
        let tap = rustmin_vpn::tunnel::tap::LinuxTap::open(&name)
            .map_err(|e| anyhow::anyhow!("TAP {name}: {e}"))?;
        configure_tap(&name, VIP_B).await;
        let plane = Arc::new(DataPlane::new(
            NodeAddr::new(mac_for_vip(VIP_B), VIP_B),
            RID_B,
            Arc::new(LocalTap {
                device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Linux(tap)),
                mtu: 1500,
            }),
        ));
        println!("CLI_B_TAP {name}");

        let target = DialTarget {
            rid: RID_A,
            vip: VIP_A,
            server: match broker.ip() {
                std::net::IpAddr::V4(v) => v.octets(),
                other => anyhow::bail!("broker ip is not ipv4: {other}"),
            },
            port: broker.port(),
            own_rid: RID_B,
            name: "acceptor-2nat".to_string(),
            credential: CREDENTIAL.to_vec(),
            server_key_modulus: module,
            relay_only: false,
            prefer_direct: false,
            is_acceptor: true,
        };
        let rules = RaceTimings::for_tests();
        let (offer, mut session, _stream) =
            open_broker_session(&target, &rules).map_err(|e| anyhow::anyhow!("session: {e}"))?;

        let sm = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let _ = sm.set_nonblocking(true);
        let finish = Arc::new(AtomicBool::new(false));
        let discovered = rustmin_vpn::nat::ues::discover(
            &sm,
            &ues_hosts(),
            &ues_draw(),
            BASE_PORT,
            PORT_COUNT,
            Duration::from_millis(2500),
            Some(&finish),
        );
        let Some(result) = discovered else {
            anyhow::bail!("UES did not discover B's mapped endpoint");
        };
        println!(
            "CLI_B_UES endpoint={} class={:?}",
            result.endpoint, result.class
        );
        let nonce = random_nonce()?;
        let announcement = rustmin_vpn::protocol::control::build_mapped_announcement(
            offer.cid,
            match result.endpoint.ip() {
                std::net::IpAddr::V4(v) => v,
                _ => std::net::Ipv4Addr::UNSPECIFIED,
            },
            result.endpoint.port(),
            Some(nonce),
        )?;
        session
            .send(&announcement)
            .map_err(|e| anyhow::anyhow!("op 3: {e}"))?;
        println!("CLI_B_OP3_SENT endpoint={} nonce={nonce}", result.endpoint);

        let mut destination_a: Option<std::net::SocketAddr> = None;
        let deadline = std::time::Instant::now() + Duration::from_secs(25);
        let mut empty_reads = 0usize;
        while destination_a.is_none() && std::time::Instant::now() < deadline {
            let msg = match session.receive() {
                Ok(m) => m,
                Err(e) => {
                    let text = e.to_string();
                    if text.contains("temporarily unavailable")
                        || text.contains("WouldBlock")
                        || text.contains("unavailable")
                        || text.contains("Resource temporarily unavailable")
                    {
                        empty_reads += 1;
                        if empty_reads < 200_000 {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                    }
                    eprintln!("CLI_B_SESSION {e}");
                    break;
                }
            };
            if let Ok(rustmin_vpn::protocol::control::ServerMessage::MappedEndpoint(e)) =
                rustmin_vpn::protocol::control::ServerMessage::from_bytes(&msg)
            {
                if e.cid == offer.cid {
                    destination_a = Some(e.endpoint);
                    println!("CLI_B_OP7 endpoint={}", e.endpoint);
                }
            }
        }
        let destination_a = destination_a.ok_or_else(|| anyhow::anyhow!("op 7 did not arrive"))?;
        assert!(destination_a.port() != 0, "invalid mapped endpoint");

        let _end2 = Arc::new(AtomicBool::new(false));
        let socket = tokio::net::UdpSocket::from_std(sm.try_clone()?)
            .map_err(|e| anyhow::anyhow!("socket of S_M: {e}"))?;
        let mut attempt = UdpAttempt::new(socket, PunchRole::Acceptor, nonce)
            .map_err(|e| anyhow::anyhow!("attempt: {e}"))?;
        attempt.add_candidate(destination_a);
        let chosen = attempt
            .rendezvous(&[destination_a], RENDEZVOUS_WINDOW)
            .await
            .map_err(|e| anyhow::anyhow!("punch: {e}"));
        eprintln!("CLI_B_PUNCH_RESULT {chosen:?}");
        let destination = chosen?.ok_or_else(|| anyhow::anyhow!("punch without endpoint"))?;
        println!("CLI_B_PUNCH_OK destination={destination}");
        let channel = attempt
            .connect_enet(destination, ChannelConfig::default())
            .await
            .map_err(|e| anyhow::anyhow!("enet: {e}"))?;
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
        println!("CLI_B_SH_OK rid={rid}");

        let connected = Arc::new(AtomicBool::new(true));
        let reader = plane.clone().spawn_tap_reader(connected);
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if plane.link(rid).map(|v| v.dead).unwrap_or(true) {
                break;
            }
        }
        let counters = plane.counters();
        println!(
            "CLI_B_MEASURED read={} written={} dispatched={}",
            counters.frames_read.load(Ordering::SeqCst),
            counters.frames_written.load(Ordering::SeqCst),
            counters.frames_dispatched.load(Ordering::SeqCst),
        );
        drop(reader);
        plane.close();
        println!("CLI_B_DONE");
        Ok::<(), anyhow::Error>(())
    })?;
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

fn ues_draw() -> Vec<u8> {
    let mut v = vec![0u8; 6 + 32];
    if openssl::rand::rand_bytes(&mut v).is_err() {
        v.iter_mut().for_each(|b| *b = 0);
    }
    v
}

fn spawn_ns(exe: &std::path::Path, role: &str, pid_name: &str) -> Result<std::process::Child> {
    let script = format!(
        "echo $$ > {DIR}/{pid}; exec {exe} --nocapture --exact two_independent_nats_mapped_path --test-threads=1",
        DIR = DIR,
        pid = pid_name,
        exe = exe.display(),
    );
    Ok(Command::new("unshare")
        .args(["--net", "--fork", "bash", "-c", &script])
        .env("TWO_MAPPED_ROLE", role)
        .stdout(if role == "nat_a" || role == "nat_b" {
            Stdio::inherit()
        } else {
            Stdio::piped()
        })
        .spawn()?)
}

#[test]
fn two_independent_nats_mapped_path() -> Result<()> {
    if let Ok(role) = std::env::var("TWO_MAPPED_ROLE") {
        if !has_privilege() {
            println!("TWO_MAPPED SKIPPED: without CAP_NET_ADMIN");
            return Ok(());
        }
        match role.as_str() {
            "nat_a" => child_nat('a')?,
            "nat_b" => child_nat('b')?,
            "cli_a" => child_cli_a()?,
            "cli_b" => child_cli_b()?,
            _ => {}
        }
        std::process::exit(0);
    }
    if !has_privilege() {
        eprintln!("TWO_MAPPED SKIPPED: without CAP_NET_ADMIN (run as root)");
        return Ok(());
    }

    let exe = std::env::current_exe().expect("current_exe");
    clear_files();
    let _ = std::fs::remove_file(format!("{DIR}/log"));
    for link in [
        VETH_CLI_A,
        VETH_INT_A,
        VETH_EXT_A,
        VETH_OUTSIDE_A,
        VETH_CLI_B,
        VETH_INT_B,
        VETH_EXT_B,
        VETH_OUTSIDE_B,
    ] {
        let _ = Command::new("ip").args(["link", "del", link]).output();
    }
    for a in [IP_EXT_OUTSIDE_A, IP_EXT_OUTSIDE_B] {
        let _ = Command::new("ip")
            .args(["addr", "del", &format!("{a}/24"), "dev", VETH_OUTSIDE_A])
            .output();
        let _ = Command::new("ip")
            .args(["addr", "del", &format!("{a}/24"), "dev", VETH_OUTSIDE_B])
            .output();
    }

    let links = [
        (VETH_CLI_A, VETH_INT_A),
        (VETH_EXT_A, VETH_OUTSIDE_A),
        (VETH_CLI_B, VETH_INT_B),
        (VETH_EXT_B, VETH_OUTSIDE_B),
    ];
    for (a, b) in links {
        let created = Command::new("ip")
            .args(["link", "add", a, "type", "veth", "peer", "name", b])
            .output()
            .expect("create veth pair");
        assert!(
            created.status.success(),
            "create the veth pair {a}/{b}: {}",
            String::from_utf8_lossy(&created.stderr)
        );
    }

    let mut nat_a = spawn_ns(&exe, "nat_a", "pid_nat_a")?;
    let mut nat_b = spawn_ns(&exe, "nat_b", "pid_nat_b")?;
    let pid_nat_a = wait_for_pid("pid_nat_a")?;
    let pid_nat_b = wait_for_pid("pid_nat_b")?;
    for (veth_end, pid) in [
        (VETH_INT_A, pid_nat_a),
        (VETH_EXT_A, pid_nat_a),
        (VETH_INT_B, pid_nat_b),
        (VETH_EXT_B, pid_nat_b),
    ] {
        let moved = Command::new("ip")
            .args(["link", "set", veth_end, "netns", &pid.to_string()])
            .output()
            .expect("move veth");
        assert!(moved.status.success(), "move {veth_end}: {}", moved.status);
    }

    wait_for_file("ready_nat_a", Duration::from_secs(20))?;
    wait_for_file("ready_nat_b", Duration::from_secs(20))?;
    println!("PARENT_ROUTERS_READY");

    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "set", VETH_OUTSIDE_A, "up"],
        vec![
            "addr",
            "add",
            &format!("{IP_EXT_OUTSIDE_A}/24"),
            "dev",
            VETH_OUTSIDE_A,
        ],
        vec!["link", "set", VETH_OUTSIDE_B, "up"],
        vec![
            "addr",
            "add",
            &format!("{IP_EXT_OUTSIDE_B}/24"),
            "dev",
            VETH_OUTSIDE_B,
        ],
    ] {
        let out = Command::new("ip").args(&args).output();
        if let Ok(ref o) = out {
            if !o.status.success() {
                eprintln!(
                    "PARENT ip {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&o.stderr).trim()
                );
            }
        }
    }
    let _ = Command::new("sysctl")
        .args(["-w", "net.ipv4.ip_forward=1"])
        .output();
    let links = Command::new("ip").args(["-o", "link", "show"]).output();
    println!(
        "PARENT_LINKS {:?}",
        links.map(|o| String::from_utf8_lossy(&o.stdout).to_string())
    );

    let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
    std::fs::write(now("modulus"), rsa.n().to_vec())?;
    let listener_a = match TcpListener::bind(format!("{IP_EXT_OUTSIDE_A}:0")) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("PARENT_BIND_A_FAILED {e}");
            let _ = std::fs::write(now("end"), "");
            return Err(anyhow::anyhow!("bind of broker A: {e}"));
        }
    };
    let listener_b = match TcpListener::bind(format!("{IP_EXT_OUTSIDE_B}:0")) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("PARENT_BIND_B_FAILED {e}");
            let _ = std::fs::write(now("end"), "");
            return Err(anyhow::anyhow!("bind of broker B: {e}"));
        }
    };
    let broker_a = listener_a.local_addr()?;
    let broker_b = listener_b.local_addr()?;
    std::fs::write(now("broker_a"), broker_a.to_string())?;
    std::fs::write(now("broker_b"), broker_b.to_string())?;
    println!("PARENT_BROKER {broker_a} / {broker_b}");
    let alternation = Arc::new(Mutex::new(Alternation::default()));
    let _broker_a_t = run_broker_session(
        listener_a,
        rsa.clone(),
        CID_A,
        RID_B,
        true,
        Arc::clone(&alternation),
    );
    let _broker_b_t = run_broker_session(
        listener_b,
        rsa.clone(),
        CID_B,
        RID_A,
        false,
        Arc::clone(&alternation),
    );

    let ues_end = Arc::new(AtomicBool::new(false));
    let ues = {
        let finish = Arc::clone(&ues_end);
        std::thread::spawn(move || {
            let mut a = match TestServer::start([0, 0, 0, 0], BASE_PORT, PORT_COUNT) {
                Ok(s) => s,
                Err(_) => return 0u16,
            };
            let _ = a.serve(true);
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            while !finish.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            a.shutdown();
            a.port()
        })
    };

    let cli_b = spawn_ns(&exe, "cli_b", "pid_cli_b")?;
    let pid_cli_b = wait_for_pid("pid_cli_b")?;
    let moved_b = Command::new("ip")
        .args(["link", "set", VETH_CLI_B, "netns", &pid_cli_b.to_string()])
        .output()
        .expect("move the veth of client B");
    assert!(
        moved_b.status.success(),
        "move {VETH_CLI_B}: {}",
        moved_b.status
    );
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime of the parent")
        .block_on(async {
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
    let cli_a = spawn_ns(&exe, "cli_a", "pid_cli_a")?;
    let pid_cli_a = wait_for_pid("pid_cli_a")?;
    let moved_a = Command::new("ip")
        .args(["link", "set", VETH_CLI_A, "netns", &pid_cli_a.to_string()])
        .output()
        .expect("move the veth of client A");
    assert!(
        moved_a.status.success(),
        "move {VETH_CLI_A}: {}",
        moved_a.status
    );
    println!("PARENT_CLIENTS_STARTED");

    let capture_file = capture_punches()?;

    let end_a = wait_for_child(cli_a, "A");
    let end_b = wait_for_child(cli_b, "B");
    ues_end.store(true, Ordering::SeqCst);
    let _ = ues.join();
    let _ = std::fs::write(now("end"), "");
    let _ = nat_a.kill();
    let _ = nat_b.kill();
    let _ = nat_a.wait();
    let _ = nat_b.wait();

    if let Ok(c) = std::fs::read_to_string(&capture_file) {
        println!("PARENT_CAPTURE\n{c}");
    }
    let log_text = std::fs::read_to_string(format!("{DIR}/log")).unwrap_or_default();
    let combined = format!("{end_a}\n{end_b}\n{log_text}");
    println!("PARENT_LOG\n{log_text}");
    for mark_txt in ["CLI_B_UES", "CLI_B_OP3_SENT", "CLI_B_OP7"] {
        assert!(
            combined.contains(mark_txt),
            "missing {mark_txt}: the topology or the relay did not work"
        );
    }
    assert!(
        end_a.contains("PROOF_TWO_NAT_OK"),
        "the punch did not cross the two NATs"
    );
    assert!(
        end_a.contains("CLI_A_PING_STATUS=Some(0)"),
        "the ping did not get through"
    );
    clear_state();
    println!("PROOF_TWO_NAT_DONE");
    Result::Ok(())
}

fn now(name: &str) -> String {
    format!("{DIR}/{name}")
}

fn capture_punches() -> Result<String> {
    let file = now("punches.log");
    let _ = std::fs::remove_file(&file);
    let mut dump = Command::new("tcpdump")
        .args([
            "-i", "any", "-nn", "-l", "-X", "-c", "2000", "udp", "and", "greater", "6",
        ])
        .stdout(std::fs::File::create(&file)?)
        .stderr(Stdio::null())
        .spawn()?;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(50));
        let _ = dump.kill();
        let _ = dump.wait();
    });
    Ok(file)
}

fn wait_for_child(f: std::process::Child, name: &str) -> String {
    let outbound = f.wait_with_output().expect("wait");
    let text = String::from_utf8_lossy(&outbound.stdout).to_string();
    println!("--- child {name} status={:?} ---\n{text}", outbound.status);
    if !outbound.status.success() {
        eprintln!("CHILD_{name}_FAILED status={:?}", outbound.status);
    }
    text
}

fn clear_state() {
    for link in [
        VETH_CLI_A,
        VETH_INT_A,
        VETH_EXT_A,
        VETH_OUTSIDE_A,
        VETH_CLI_B,
        VETH_INT_B,
        VETH_EXT_B,
        VETH_OUTSIDE_B,
    ] {
        let _ = Command::new("ip").args(["link", "del", link]).output();
    }
    for a in [IP_EXT_OUTSIDE_A, IP_EXT_OUTSIDE_B] {
        let _ = Command::new("ip")
            .args(["addr", "del", &format!("{a}/24"), "dev", "lo"])
            .output();
    }
    let _ = Command::new("sysctl")
        .args(["-w", "net.ipv4.ip_forward=0"])
        .output();
    let _ = std::fs::write(now("end"), "");
}
