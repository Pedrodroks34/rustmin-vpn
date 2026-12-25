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
use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RID_A: u64 = 5_810_001;
const RID_B: u64 = 5_810_002;
const VIP_A: [u8; 4] = [26, 21, 0, 1];
const VIP_B: [u8; 4] = [26, 21, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential-2nat";
const PEER_SECRET: &[u8] = b"broker-secret-op11-2nat";
const CID_A: u64 = 0x646f_6973_6e61_7403;
const CID_B: u64 = 0x646f_6973_6e61_7404;
const OFFER_SID: u32 = 0x3131;

const DIR: &str = "target/test-output/two_nat";

const IP_CLI_A: &str = "10.32.1.2";
const IP_NAT_A_INT: &str = "10.32.1.1";
const IP_EXT_A: &str = "198.51.100.1";
const IP_MIDDLE_A: &str = "198.51.100.2";
const IP_CLI_B: &str = "10.32.2.2";
const IP_NAT_B_INT: &str = "10.32.2.1";
const IP_EXT_B: &str = "192.0.2.1";
const IP_MIDDLE_B: &str = "192.0.2.2";

const L_CLI_A: &str = "nataclient";
const L_NAT_A_INT: &str = "natainner";
const L_NAT_A_EXT: &str = "nataouter";
const L_MIDDLE_A: &str = "natamiddle";
const L_MIDDLE_B: &str = "natbmiddle";
const L_NAT_B_EXT: &str = "natbouter";
const L_NAT_B_INT: &str = "natbinner";
const L_CLI_B: &str = "natbclient";

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);
const TAG_HOSTS_UES: TlvTag = TlvTag(0x0000_1340);
const TAG_HOST_UES: TlvTag = TlvTag(0x0e00_036c);

const ROLES: [&str; 5] = ["middle", "nat_a", "nat_b", "cli_a", "cli_b"];

fn ues_hosts() -> Vec<[u8; 4]> {
    vec![
        IP_MIDDLE_A.parse::<std::net::Ipv4Addr>().unwrap().octets(),
        IP_MIDDLE_B.parse::<std::net::Ipv4Addr>().unwrap().octets(),
    ]
}

fn has_privilege() -> bool {
    let probe = format!("probe{}", std::process::id() % 100_000);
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

fn now(name: &str) -> String {
    format!("{DIR}/{name}")
}

fn clear_files() {
    let _ = std::fs::create_dir_all(DIR);
    for name in [
        "pid_middle",
        "pid_nat_a",
        "pid_nat_b",
        "pid_cli_a",
        "pid_cli_b",
        "broker_a",
        "broker_b",
        "ready_middle",
        "ready_nat_a",
        "ready_nat_b",
        "ready_cli_a",
        "ready_cli_b",
        "map_a",
        "map_b",
        "end",
        "result_cli_a",
        "result_cli_b",
        "log_text",
    ] {
        let _ = std::fs::remove_file(now(name));
    }
}

fn wait_for_file(name: &str, deadline: Duration) -> Result<String> {
    let finish = Instant::now() + deadline;
    loop {
        match std::fs::read_to_string(now(name)) {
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
    wait_for_file(name, Duration::from_secs(30))?
        .parse::<u32>()
        .map_err(|e| anyhow::anyhow!("invalid pid ({name}): {e}"))
}

#[derive(Default)]
struct Alternation {
    a_mapped: Option<(std::net::SocketAddr, u16)>,
    b_mapped: Option<(std::net::SocketAddr, u16)>,
    a_udp: Option<(Vec<std::net::SocketAddr>, Option<u16>)>,
    b_udp: Option<(Vec<std::net::SocketAddr>, Option<u16>)>,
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

fn can_deliver_mapped(is_a: bool) -> bool {
    !is_a
        || std::env::var_os("TWO_NAT_CLI_TEST_BIN").is_none()
        || std::fs::read_to_string(now("output_cli_b")).is_ok_and(|log| {
            log.lines()
                .any(|line| line.contains("acceptor probe") && line.contains("sent=true"))
        })
}

fn run_broker_session(
    listen_socket: TcpListener,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    cid: u64,
    offered_rid: u64,
    is_a: bool,
    control: String,
    alternation: Arc<Mutex<Alternation>>,
) -> std::thread::JoinHandle<Result<()>> {
    std::thread::spawn(move || -> Result<()> {
        let private_key = PrivateKey::from_rsa(rsa);
        let (stream, _origin) = listen_socket.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(180)))?;
        stream.set_write_timeout(Some(Duration::from_secs(180)))?;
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
        let mut op29_sent = false;
        loop {
            match session.receive() {
                Ok(msg) => match client_opcode(&msg) {
                    Some(op) if op == ClientOp::Heartbeat as u32 => {
                        let mut response = TlvEncoder::new();
                        response.message(SERVER_DIRECTION, ServerOp::Heartbeat as u32)?;
                        session.send(&response.into_inner())?;
                    }
                    Some(op) if op == ClientOp::TcpCandidates as u32 => {
                        let empty = rustmin_vpn::protocol::control::TcpCandidates {
                            cid,
                            candidates: Vec::new(),
                        };
                        session.send(&empty.as_bytes())?;
                    }
                    Some(op) if op == ClientOp::UdpCandidates as u32 => {
                        let msg_tlv = TlvMessage::parse(&msg)?;
                        let (candidate_list, nonce) = read_udp_announcement(&msg_tlv)?;
                        {
                            let mut g = alternation.lock().unwrap_or_else(|e| e.into_inner());
                            if is_a {
                                g.a_udp = Some((candidate_list.clone(), nonce));
                            } else {
                                g.b_udp = Some((candidate_list.clone(), nonce));
                            }
                        }
                        println!(
                            "BROKER_OP28 cid={cid:x} candidates={candidate_list:?} nonce={nonce:?}"
                        );
                        if !op29_sent {
                            let another = {
                                let g = alternation.lock().unwrap_or_else(|e| e.into_inner());
                                if is_a {
                                    g.b_udp.clone()
                                } else {
                                    g.a_udp.clone()
                                }
                            };
                            if let Some((candidate_list, nonce)) = another {
                                if !candidate_list.is_empty() {
                                    let announcement =
                                        rustmin_vpn::protocol::control::UdpCandidates {
                                            cid,
                                            candidates: candidate_list,
                                            nonce,
                                        };
                                    session.send(&announcement.as_bytes())?;
                                    op29_sent = true;
                                    println!("BROKER_OP29_RELAYED cid={cid:x}");
                                }
                            }
                        }
                    }
                    Some(op) if op == ClientOp::MappedEndpoint as u32 => {
                        let msg_tlv = TlvMessage::parse(&msg)?;
                        let (endpoint, nonce) = read_mapped_announcement(&msg_tlv)?;
                        let another = {
                            let mut g = alternation.lock().unwrap_or_else(|e| e.into_inner());
                            if is_a {
                                g.a_mapped = Some((endpoint, nonce.unwrap_or(0)));
                            } else {
                                g.b_mapped = Some((endpoint, nonce.unwrap_or(0)));
                            }
                            let _ = std::fs::write(
                                now(&format!("map_{}", if is_a { "a" } else { "b" })),
                                endpoint.to_string(),
                            );
                            println!("BROKER_MAP_{} {endpoint}", if is_a { "A" } else { "B" });
                            if is_a {
                                g.b_mapped
                            } else {
                                g.a_mapped
                            }
                        };
                        println!(
                            "BROKER_OP3 cid={cid:x} endpoint={endpoint} nonce={nonce:?} other={another:?}"
                        );
                        if !op7_sent && can_deliver_mapped(is_a) {
                            if let Some((other_endpoint, other_nonce)) = another {
                                let (other_endpoint, other_nonce) = if control == "wrong_mapped" {
                                    (
                                        std::net::SocketAddr::new(other_endpoint.ip(), 45999),
                                        other_nonce,
                                    )
                                } else {
                                    (other_endpoint, other_nonce)
                                };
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
                    if !op7_sent && can_deliver_mapped(is_a) {
                        let another = {
                            let g = alternation.lock().unwrap_or_else(|e| e.into_inner());
                            if is_a {
                                g.b_mapped
                            } else {
                                g.a_mapped
                            }
                        };
                        if let Some((other_endpoint, other_nonce)) = another {
                            let (other_endpoint, other_nonce) = if control == "wrong_mapped" {
                                (
                                    std::net::SocketAddr::new(other_endpoint.ip(), 45999),
                                    other_nonce,
                                )
                            } else {
                                (other_endpoint, other_nonce)
                            };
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
                    if !op29_sent {
                        let another = {
                            let g = alternation.lock().unwrap_or_else(|e| e.into_inner());
                            if is_a {
                                g.b_udp.clone()
                            } else {
                                g.a_udp.clone()
                            }
                        };
                        if let Some((candidate_list, nonce)) = another {
                            if !candidate_list.is_empty() {
                                let announcement = rustmin_vpn::protocol::control::UdpCandidates {
                                    cid,
                                    candidates: candidate_list,
                                    nonce,
                                };
                                session.send(&announcement.as_bytes())?;
                                op29_sent = true;
                                println!("BROKER_OP29_RELAYED_LATE cid={cid:x}");
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    })
}

fn read_udp_announcement(msg: &TlvMessage) -> Result<(Vec<std::net::SocketAddr>, Option<u16>)> {
    use rustmin_vpn::protocol::control::{
        TAG_CANDIDATE, TAG_CANDIDATE_IP, TAG_CANDIDATE_PORT, TAG_NONCE, TAG_UDP_CANDIDATES,
    };
    let internal = msg
        .get_buffer(TAG_UDP_CANDIDATES)
        .ok_or_else(|| anyhow::anyhow!("op 28 without a candidates container"))?;
    let internal = TlvMessage::parse(internal)?;
    let mut candidate_list = Vec::new();
    for log_text in internal.get_all(TAG_CANDIDATE) {
        let Ok(body_bytes) = TlvMessage::parse(log_text.as_bytes()) else {
            continue;
        };
        let Some(text) = body_bytes.get(TAG_CANDIDATE_IP).and_then(|r| r.as_string()) else {
            continue;
        };
        let Ok(ip) = text.trim().parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        let Some(port) = body_bytes.get_u32(TAG_CANDIDATE_PORT) else {
            continue;
        };
        candidate_list.push(std::net::SocketAddr::new(
            std::net::IpAddr::V4(ip),
            port as u16,
        ));
    }
    let nonce = internal
        .get_u32(TAG_NONCE)
        .filter(|v| (1..=u16::MAX as u32).contains(v))
        .map(|v| v as u16);
    Ok((candidate_list, nonce))
}

fn nat_rules(int: &str, ext: &str, ext_ip: &str, priv_cli: &str) -> Vec<Vec<String>> {
    vec![
        vec![
            "-t".into(),
            "nat".into(),
            "-A".into(),
            "POSTROUTING".into(),
            "-o".into(),
            ext.into(),
            "-j".into(),
            "SNAT".into(),
            "--to-source".into(),
            ext_ip.into(),
        ],
        vec![
            "-t".into(),
            "nat".into(),
            "-A".into(),
            "PREROUTING".into(),
            "-d".into(),
            ext_ip.into(),
            "-j".into(),
            "DNAT".into(),
            "--to-destination".into(),
            priv_cli.into(),
        ],
        vec![
            "-A".into(),
            "FORWARD".into(),
            "-i".into(),
            int.into(),
            "-o".into(),
            ext.into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec![
            "-A".into(),
            "FORWARD".into(),
            "-i".into(),
            ext.into(),
            "-o".into(),
            int.into(),
            "-m".into(),
            "conntrack".into(),
            "--ctstate".into(),
            "DNAT".into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec![
            "-A".into(),
            "FORWARD".into(),
            "-i".into(),
            ext.into(),
            "-o".into(),
            int.into(),
            "-m".into(),
            "state".into(),
            "--state".into(),
            "RELATED,ESTABLISHED".into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
    ]
}

fn args_iptables<'a>(rule: &'a [String], mode: &'static str) -> Vec<&'a str> {
    let mut v: Vec<&str> = vec!["iptables"];
    for s in rule {
        if s == "-A" {
            v.push(mode);
        } else {
            v.push(s.as_str());
        }
    }
    v
}

fn run(args: &[&str]) -> Result<()> {
    let out = match Command::new(args[0]).args(&args[1..]).output() {
        Ok(o) => o,
        Err(e) => anyhow::bail!("{:?}: {e}", args),
    };
    if out.status.success() {
        Ok(())
    } else {
        anyhow::bail!(
            "{:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        )
    }
}

fn run_ip(args: &[&str]) -> Result<()> {
    let mut complete: Vec<&str> = vec!["ip"];
    complete.extend_from_slice(args);
    run(&complete)
}

fn run_ip_ignoring_errors(args: &[&str]) {
    let mut complete: Vec<&str> = vec!["ip"];
    complete.extend_from_slice(args);
    run_ignoring_errors(&complete);
}

fn run_ignoring_errors(args: &[&str]) {
    let _ = Command::new(args[0]).args(&args[1..]).output();
}

fn disable_rp_filter(ifaces: &[&str]) {
    let mut keys = vec![
        "net.ipv4.conf.all.rp_filter".to_string(),
        "net.ipv4.conf.default.rp_filter".to_string(),
    ];
    for iface in ifaces {
        keys.push(format!("net.ipv4.conf.{iface}.rp_filter"));
    }
    for the_key in keys {
        let _ = Command::new("sysctl")
            .args(["-w", &format!("{the_key}=0")])
            .output();
    }
}

fn wait_for_link(name: &str, deadline: Duration) -> Result<()> {
    let finish = Instant::now() + deadline;
    while Instant::now() < finish {
        if outbound(&["ip", "link", "show", name]).contains(name) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    anyhow::bail!("veth {name} did not appear within {deadline:?}");
}

fn outbound(args: &[&str]) -> String {
    Command::new(args[0])
        .args(&args[1..])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

fn ip_format(vip: [u8; 4]) -> String {
    vip.iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

async fn configure_tap(name: &str, vip: [u8; 4]) {
    let ip = ip_format(vip);
    let mac = mac_for_vip(vip)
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
        run_ip_ignoring_errors(&args);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
}

fn ues_draw() -> Vec<u8> {
    let mut v = vec![0u8; 6 + 32];
    if openssl::rand::rand_bytes(&mut v).is_err() {
        v.iter_mut().for_each(|b| *b = 0);
    }
    v
}

fn mark_event(name: &str) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(now("log_text"))?;
    writeln!(f, "{name}")
}

fn run_role(role: &str) -> Result<bool> {
    let Some(binary) = std::env::var_os("GUI_NAT_TEST_BIN") else {
        return Ok(false);
    };
    let dir = std::path::Path::new(DIR).canonicalize()?;
    let status = Command::new(binary)
        .args(["--ignored", "--exact", "role_two_nats", "--nocapture"])
        .env("GUI_NAT_ROLE", role)
        .env("GUI_NAT_DIR", dir)
        .env("GUI_SMOKE_OUTBOUND", "1")
        .status()?;
    anyhow::ensure!(status.success(), "role {role}: {status}");
    Ok(true)
}

fn role_middle() -> Result<()> {
    let middle_a = L_MIDDLE_A.to_string();
    let middle_b = L_MIDDLE_B.to_string();
    wait_for_link(&middle_a, Duration::from_secs(60))?;
    wait_for_link(&middle_b, Duration::from_secs(60))?;
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "set", &middle_a, "up"],
        vec![
            "addr",
            "add",
            &format!("{IP_MIDDLE_A}/24"),
            "dev",
            &middle_a,
        ],
        vec!["link", "set", &middle_b, "up"],
        vec![
            "addr",
            "add",
            &format!("{IP_MIDDLE_B}/24"),
            "dev",
            &middle_b,
        ],
    ] {
        run_ip(&args)?;
    }
    disable_rp_filter(&[&middle_a, &middle_b, "lo"]);
    let _ = Command::new("sysctl")
        .args(["-w", "net.ipv4.ip_forward=1"])
        .output();
    for args in [
        vec![
            "-A", "FORWARD", "-i", &middle_a, "-o", &middle_b, "-j", "ACCEPT",
        ],
        vec![
            "-A", "FORWARD", "-i", &middle_b, "-o", &middle_a, "-j", "ACCEPT",
        ],
    ] {
        run_ip_ignoring_errors(&args);
    }
    run_ignoring_errors(&["-P", "FORWARD", "DROP"]);

    if run_role("middle")? {
        return Ok(());
    }
    let pem = std::fs::read(now("key.pem")).map_err(|e| anyhow::anyhow!("key.pem: {e}"))?;
    let rsa =
        openssl::rsa::Rsa::private_key_from_pem(&pem).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
    let control = std::env::var("TWO_NAT_CONTROL").unwrap_or_default();

    let listener_a = TcpListener::bind(format!("{IP_MIDDLE_A}:0"))?;
    let listener_b = TcpListener::bind(format!("{IP_MIDDLE_B}:0"))?;
    let broker_a = listener_a.local_addr()?;
    let broker_b = listener_b.local_addr()?;
    std::fs::write(now("broker_a"), broker_a.to_string())?;
    std::fs::write(now("broker_b"), broker_b.to_string())?;
    println!("MIDDLE_BROKER {broker_a} / {broker_b}");

    let alternation = Arc::new(Mutex::new(Alternation::default()));
    let session_a = run_broker_session(
        listener_a,
        rsa.clone(),
        CID_A,
        RID_B,
        true,
        control.clone(),
        Arc::clone(&alternation),
    );
    let session_b = run_broker_session(
        listener_b,
        rsa.clone(),
        CID_B,
        RID_A,
        false,
        control.clone(),
        Arc::clone(&alternation),
    );

    let ues_end = Arc::new(AtomicBool::new(false));
    let ues = {
        let finish = Arc::clone(&ues_end);
        std::thread::spawn(move || {
            let mut a = match TestServer::start([0, 0, 0, 0], BASE_PORT, PORT_COUNT) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("MIDDLE_UES_FAILED {e}");
                    return 0u16;
                }
            };
            let _ = a.serve(true);
            let deadline = Instant::now() + Duration::from_secs(300);
            while !finish.load(Ordering::SeqCst) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
            }
            a.shutdown();
            a.port()
        })
    };
    std::fs::write(now("ready_middle"), "")?;

    let end_file = now("end");
    let deadline = Instant::now() + Duration::from_secs(600);
    while Instant::now() < deadline && !std::path::Path::new(&end_file).exists() {
        std::thread::sleep(Duration::from_millis(200));
    }
    ues_end.store(true, Ordering::SeqCst);
    let _ = ues.join();
    let _ = session_a.join();
    let _ = session_b.join();
    println!("MIDDLE_END");
    Ok(())
}

fn role_nat(side: char) -> Result<()> {
    let (int, ext, ext_ip, priv_cli, neighbor) = if side == 'a' {
        (
            L_NAT_A_INT.to_string(),
            L_NAT_A_EXT.to_string(),
            IP_EXT_A.to_string(),
            IP_CLI_A.to_string(),
            IP_MIDDLE_A.to_string(),
        )
    } else {
        (
            L_NAT_B_INT.to_string(),
            L_NAT_B_EXT.to_string(),
            IP_EXT_B.to_string(),
            IP_CLI_B.to_string(),
            IP_MIDDLE_B.to_string(),
        )
    };
    wait_for_link(&int, Duration::from_secs(60))?;
    wait_for_link(&ext, Duration::from_secs(60))?;
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "set", &int, "up"],
        vec![
            "addr",
            "add",
            &format!(
                "{}/24",
                if side == 'a' {
                    IP_NAT_A_INT
                } else {
                    IP_NAT_B_INT
                }
            ),
            "dev",
            &int,
        ],
        vec!["link", "set", &ext, "up"],
        vec!["addr", "add", &format!("{ext_ip}/24"), "dev", &ext],
        vec!["route", "add", "default", "via", &neighbor],
    ] {
        run_ip(&args)?;
    }
    disable_rp_filter(&[&int, &ext, "lo"]);
    let _ = Command::new("sysctl")
        .args(["-w", "net.ipv4.ip_forward=1"])
        .output();
    for rule in nat_rules(&int, &ext, &ext_ip, &priv_cli) {
        let args = args_iptables(&rule, "-A");
        run(&args)?;
    }
    run_ignoring_errors(&["-P", "FORWARD", "DROP"]);
    let rules = outbound(&["iptables-save"]);
    std::fs::write(now(&format!("rules_nat_{side}.txt")), &rules)?;
    println!("NAT{side}_RULES\n{rules}");

    let mut capture = Command::new("tcpdump")
        .args([
            "-i",
            &ext,
            "-nn",
            "--immediate-mode",
            "-U",
            "-s",
            "0",
            "-w",
            &now(&format!("capture_nat_{side}.pcap")),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    std::fs::write(now(&format!("ready_nat_{side}")), "")?;
    let end_file = now("end");
    let deadline = Instant::now() + Duration::from_secs(600);
    while Instant::now() < deadline && !std::path::Path::new(&end_file).exists() {
        std::thread::sleep(Duration::from_millis(200));
    }
    if capture.try_wait()?.is_none() {
        let _ = Command::new("kill")
            .args(["-INT", &capture.id().to_string()])
            .status()?;
        capture.wait()?;
    }
    std::fs::write(
        now(&format!("counters_nat_{side}.txt")),
        outbound(&["iptables-save", "-c"]),
    )?;
    println!("NAT{side}_END");
    Ok(())
}

fn role_cli_a() -> Result<()> {
    let module = std::fs::read(now("modulus")).map_err(|e| anyhow::anyhow!("modulus: {e}"))?;
    let address = if std::env::var_os("GUI_NAT_TEST_BIN").is_some() {
        "198.51.100.2:17301".to_owned()
    } else {
        wait_for_file("broker_a", Duration::from_secs(60))?
    };
    let broker: std::net::SocketAddr = address.parse()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        wait_for_link(L_CLI_A, Duration::from_secs(60))?;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", L_CLI_A, "up"],
            vec!["addr", "add", &format!("{IP_CLI_A}/24"), "dev", L_CLI_A],
            vec!["route", "add", "default", "via", IP_NAT_A_INT],
        ] {
            run_ip_ignoring_errors(&args);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        if run_role("cli_a")? {
            return Ok(());
        }

        let name = format!("tapa{}", std::process::id() % 100_000);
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
        std::fs::write(now("ready_cli_a"), "")?;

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
            name: "initiator".to_string(),
            credential: CREDENTIAL.to_vec(),
            server_key_modulus: module,
            relay_only: false,
            prefer_direct: false,
            is_acceptor: false,
        };
        if std::env::var_os("TWO_NAT_CLI_TEST_BIN").is_some() {
            wait_for_file("map_b", Duration::from_secs(25))?;
        }
        let outbound = orch
            .connect_with_timings(&plane, target, RaceTimings::for_tests())
            .await;
        let (rid, transport) = match outbound {
            Ok(v) => v,
            Err(e) => {
                println!("CLI_A_NEGOTIATION_FAILED {e}");
                let _ = mark_event(&format!("CLI_A_NEGOTIATION_FAILED {e}"));
                std::fs::write(now("result_cli_a"), format!("the negotiation failed: {e}"))?;
                return Err(anyhow::anyhow!("negotiation: {e}"));
            }
        };
        println!("CLI_A_NEGOTIATION rid={rid} transport={transport}");
        let _ = mark_event(&format!(
            "CLI_A_NEGOTIATION rid={rid} transport={transport}"
        ));
        let view = plane.link(rid).expect("peer in the data plane");
        assert_eq!(
            view.peer_mac,
            mac_for_vip(VIP_B),
            "the MAC of the peer is the one of the VIP of B"
        );

        let connected = Arc::new(AtomicBool::new(true));
        let reader = plane.clone().spawn_tap_reader(connected);
        if std::env::var_os("TWO_NAT_CLI_TEST_BIN").is_some() {
            anyhow::ensure!(transport == "enet", "unexpected transport: {transport}");
            let udp = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::from(VIP_A), 0)).await?;
            let destination = (std::net::Ipv4Addr::from(VIP_B), 35350);
            udp.connect(destination).await?;
            anyhow::ensure!(udp.send(b"payload-A-into-B").await? == 16);
            let mut response = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(8), udp.recv(&mut response)).await??;
            anyhow::ensure!(&response[..n] == b"payload-B-into-A");
            println!(
                "TWO_NAT_A_PAYLOAD_OK destination={}:{} bytes_sent=16 bytes_received={n}",
                destination.0, destination.1
            );
            std::fs::write(now("result_cli_a"), "ENET payload checked at both ends")?;
            drop(reader);
            plane.close();
            return Ok(());
        }
        let target_ping = ip_format(VIP_B);
        let ping_output = Command::new("ping")
            .args(["-c", "6", "-W", "5", "-i", "0.4", &target_ping])
            .output()
            .expect("ping");
        let text = String::from_utf8_lossy(&ping_output.stdout).to_string();
        println!("CLI_A_PING_STATUS={:?}", ping_output.status.code());
        let _ = mark_event(&format!(
            "CLI_A_PING_STATUS={:?}",
            ping_output.status.code()
        ));
        println!("CLI_A_PING\n{text}");
        let counters = plane.counters();
        println!(
            "CLI_A_MEASURED read={} written={} dispatched={}",
            counters.frames_read.load(Ordering::SeqCst),
            counters.frames_written.load(Ordering::SeqCst),
            counters.frames_dispatched.load(Ordering::SeqCst),
        );
        drop(reader);
        plane.close();
        let ok =
            ping_output.status.success() && counters.frames_dispatched.load(Ordering::SeqCst) > 0;
        std::fs::write(
            now("result_cli_a"),
            format!(
                "transport={transport} ping={:?} dispatched={}",
                ping_output.status.code(),
                counters.frames_dispatched.load(Ordering::SeqCst)
            ),
        )?;
        if !ok {
            eprintln!("CLI_A_PING_FAILED\n{text}");
            std::process::exit(2);
        }
        println!("PROOF_TWO_NAT_OK transport={transport} rid={rid}");
        let _ = mark_event(&format!("PROOF_TWO_NAT_OK transport={transport} rid={rid}"));
        println!("CLI_A_DONE");
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

fn role_cli_b() -> Result<()> {
    let module = std::fs::read(now("modulus")).map_err(|e| anyhow::anyhow!("modulus: {e}"))?;
    let address = if std::env::var_os("GUI_NAT_TEST_BIN").is_some() {
        "192.0.2.2:17301".to_owned()
    } else {
        wait_for_file("broker_b", Duration::from_secs(60))?
    };
    let broker: std::net::SocketAddr = address.parse()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        wait_for_link(L_CLI_B, Duration::from_secs(60))?;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", L_CLI_B, "up"],
            vec!["addr", "add", &format!("{IP_CLI_B}/24"), "dev", L_CLI_B],
            vec!["route", "add", "default", "via", IP_NAT_B_INT],
        ] {
            run_ip_ignoring_errors(&args);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        if run_role("cli_b")? {
            return Ok(());
        }

        if let Some(exe) = std::env::var_os("TWO_NAT_CLI_TEST_BIN") {
            let status = Command::new(exe)
                .args([
                    "--exact",
                    "client::network_session::tests::acceptor_cli_fixture_two_nats",
                    "--ignored",
                    "--nocapture",
                ])
                .env("TWO_NAT_FIXTURE", DIR)
                .env(
                    "RUST_LOG",
                    "rustmin_vpn::client::network_session=trace,rustmin_vpn::orchestration::inbound=trace,rustmin_vpn::daemon=info",
                )
                .status()?;
            anyhow::ensure!(status.success(), "acceptor fixture failed: {status}");
            return Ok(());
        }
        let name = format!("tapb{}", std::process::id() % 100_000);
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
        std::fs::write(now("ready_cli_b"), "")?;

        let control = std::env::var("TWO_NAT_CONTROL").unwrap_or_default();
        let target = DialTarget {
            rid: RID_A,
            vip: VIP_A,
            server: match broker.ip() {
                std::net::IpAddr::V4(v) => v.octets(),
                other => anyhow::bail!("broker ip is not ipv4: {other}"),
            },
            port: broker.port(),
            own_rid: RID_B,
            name: "acceptor".to_string(),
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
        let _ = mark_event(&format!("CLI_B_UES endpoint={}", result.endpoint));
        let nonce = random_nonce()?;
        let internal = sm.local_addr().ok();
        std::fs::write(
            now("map_b_internal"),
            format!(
                "{} {}\n",
                result.endpoint,
                internal
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "0.0.0.0:0".to_string())
            ),
        )?;
        println!("CONE_B external={} internal={:?}", result.endpoint, internal);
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
        println!(
            "CLI_B_OP3_SENT endpoint={} nonce={nonce}",
            result.endpoint
        );

        let mut destination_a: Option<std::net::SocketAddr> = None;
        let deadline = std::time::Instant::now() + Duration::from_secs(40);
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

        if control == "without_punch" {
            println!("CLI_B_PUNCH_OFF by the control");
            std::fs::write(now("result_cli_b"), "punch off")?;
            tokio::time::sleep(Duration::from_secs(20)).await;
            return Ok::<(), anyhow::Error>(());
        }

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
        let _ = mark_event(&format!(
            "CLI_B_UES_OK CLI_B_OP3_OK CLI_B_PUNCH_OK destination={destination} CLI_B_SH_OK rid={rid}"
        ));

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
        std::fs::write(
            now("result_cli_b"),
            format!(
                "rid={rid} read={} dispatched={}",
                counters.frames_read.load(Ordering::SeqCst),
                counters.frames_dispatched.load(Ordering::SeqCst)
            ),
        )?;
        println!("CLI_B_DONE");
        Ok::<(), anyhow::Error>(())
    })?;
    Ok(())
}

fn spawn_role(exe: &std::path::Path, role: &str) -> Result<Child> {
    let script = format!(
        "echo $$ > {}/pid_{}; exec {} --nocapture --exact role_process --test-threads=1",
        DIR,
        role,
        exe.display()
    );
    let output_file = std::fs::File::create(now(&format!("output_{role}")))?;
    let error_file = std::fs::File::create(now(&format!("error_{role}")))?;
    Ok(Command::new("unshare")
        .args(["--net", "--fork", "bash", "-c", &script])
        .env("TWO_NAT_ROLE", role)
        .env(
            "TWO_NAT_CONTROL",
            std::env::var("TWO_NAT_CONTROL").unwrap_or_default(),
        )
        .stdout(Stdio::from(output_file))
        .stderr(Stdio::from(error_file))
        .spawn()?)
}

fn clear_links() {
    for base in [
        L_CLI_A,
        L_NAT_A_INT,
        L_NAT_A_EXT,
        L_MIDDLE_A,
        L_MIDDLE_B,
        L_NAT_B_EXT,
        L_NAT_B_INT,
        L_CLI_B,
    ] {
        let text = outbound(&["ip", "-o", "link", "show"]);
        for line in text.lines() {
            let Some(after) = line.split(':').nth(1) else {
                continue;
            };
            let name = after.split_whitespace().next().unwrap_or("");
            let name = name.split('@').next().unwrap_or(name);
            if name.starts_with(base) {
                run_ignoring_errors(&["ip", "link", "del", name]);
            }
        }
    }
}

#[test]
fn role_process() {
    if let Ok(role) = std::env::var("TWO_NAT_ROLE") {
        let r = match role.as_str() {
            "middle" => role_middle(),
            "nat_a" => role_nat('a'),
            "nat_b" => role_nat('b'),
            "cli_a" => role_cli_a(),
            "cli_b" => role_cli_b(),
            _ => Ok(()),
        };
        if let Err(e) = r {
            eprintln!("ROLE_ERROR {role}: {e:?}");
            std::process::exit(3);
        }
        std::process::exit(0);
    }
}

#[test]
fn two_nats_production_crosses_and_delivers_to_tap() -> Result<()> {
    if !has_privilege() {
        eprintln!("TWO_NAT SKIPPED: without CAP_NET_ADMIN (run as root)");
        return Ok(());
    }
    let control = std::env::var("TWO_NAT_CONTROL").unwrap_or_default();
    let exe = std::env::current_exe().expect("current_exe");
    clear_files();
    clear_links();

    let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
    let pem = rsa
        .private_key_to_pem()
        .map_err(|e| anyhow::anyhow!("pem: {e}"))?;
    std::fs::write(now("key.pem"), &pem)?;
    std::fs::write(now("modulus"), rsa.n().to_vec())?;

    let mut client_children = Vec::new();
    let mut infra_children = Vec::new();
    for role in ROLES {
        let child = spawn_role(&exe, role)?;
        if role == "cli_a" || role == "cli_b" {
            client_children.push((role.to_string(), child));
        } else {
            infra_children.push((role.to_string(), child));
        }
    }
    let mut pids = Vec::new();
    for role in ROLES {
        pids.push((role.to_string(), wait_for_pid(&format!("pid_{role}"))?));
    }
    let pid_of = |role: &str| -> u32 {
        pids.iter()
            .find(|(p, _)| p == role)
            .map(|(_, pid)| *pid)
            .unwrap_or(0)
    };
    let links = [
        (L_CLI_A, L_NAT_A_INT, "cli_a", "nat_a"),
        (L_NAT_A_EXT, L_MIDDLE_A, "nat_a", "middle"),
        (L_MIDDLE_B, L_NAT_B_EXT, "middle", "nat_b"),
        (L_NAT_B_INT, L_CLI_B, "nat_b", "cli_b"),
    ];
    for (a, b, pa, pb) in links {
        run(&["ip", "link", "add", a, "type", "veth", "peer", "name", b])?;
        run(&["ip", "link", "set", a, "netns", &pid_of(pa).to_string()])?;
        run(&["ip", "link", "set", b, "netns", &pid_of(pb).to_string()])?;
    }
    for role in ROLES {
        wait_for_file(&format!("ready_{role}"), Duration::from_secs(90))?;
    }
    println!("TOPOLOGY_READY");

    let mut outputs = Vec::new();
    let mut client_successes = true;
    let limit = Instant::now() + Duration::from_secs(300);
    let mut remaining_clients = client_children;
    while !remaining_clients.is_empty() && Instant::now() < limit {
        let mut next = Vec::new();
        for (role, mut child) in remaining_clients {
            if let Ok(Some(status)) = child.try_wait() {
                let mut out = String::new();
                use std::io::Read as _;
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_string(&mut out);
                }
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut out);
                }
                println!("--- child {role} status={status:?} ---\n{out}");
                client_successes &= status.success();
                outputs.push((role, out));
            } else {
                next.push((role, child));
            }
        }
        remaining_clients = next;
        if !remaining_clients.is_empty() {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    let _ = std::fs::write(now("end"), "");
    for (role, mut child) in infra_children {
        let mut out = String::new();
        use std::io::Read as _;
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_string(&mut out);
        }
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut out);
        }
        let status = child.wait().ok();
        println!("--- child {role} status={status:?} ---\n{out}");
        outputs.push((role, out));
    }
    let mut pids_text = String::new();
    for (role, text) in &outputs {
        pids_text.push_str(&format!("=== {role} ===\n{text}\n"));
        if let Ok(content) = std::fs::read_to_string(now(&format!("output_{role}"))) {
            pids_text.push_str(&content);
        }
        if let Ok(content) = std::fs::read_to_string(now(&format!("error_{role}"))) {
            pids_text.push_str(&content);
        }
    }
    std::fs::write(now("outputs.txt"), &pids_text)?;
    clear_links();

    let log_text = std::fs::read_to_string(now("log_text")).unwrap_or_default();
    let combined = format!("{pids_text}\n{log_text}");

    if std::env::var_os("GUI_NAT_TEST_BIN").is_some() {
        anyhow::ensure!(client_successes, "a client failed");
        for mark in [
            "OUTBOUND_LOGIN",
            "NAT_MAPPED",
            "NAT_SH_OK",
            "NAT_A_PAYLOAD_OK",
            "NAT_B_PAYLOAD_OK",
        ] {
            anyhow::ensure!(combined.contains(mark), "missing evidence: {mark}");
        }
        println!("TWO_NAT_GUI_ENET_TAP_OK");
        return Ok(());
    }
    if std::env::var_os("TWO_NAT_CLI_TEST_BIN").is_some() {
        anyhow::ensure!(client_successes, "a client process failed");
        for mark in [
            "OFFER_RECEIVED",
            "candidates received by acceptor correlation=1 op=7 reason=\"forwarded\"",
            "acceptor probe",
            "the UDP path to the peer is open",
            "link connected on the inbound path and registered in the data plane",
            "CLI_A_NEGOTIATION rid=5810002 transport=enet",
            "TWO_NAT_A_PAYLOAD_OK",
            "TWO_NAT_B_PAYLOAD_OK",
        ] {
            anyhow::ensure!(combined.contains(mark), "missing evidence: {mark}");
        }
        println!("TWO_NAT_CLI_ENET_BOTH_WAYS_OK");
        return Ok(());
    }
    match control.as_str() {
        "" => {
            for mark_txt in [
                "CLI_B_UES",
                "CLI_B_OP3_SENT",
                "CLI_B_OP7",
                "CLI_B_PUNCH_OK",
                "CLI_B_SH_OK",
                "CLI_A_NEGOTIATION",
                "PROOF_TWO_NAT_OK",
            ] {
                assert!(
                    combined.contains(mark_txt),
                    "missing {mark_txt}: the production traversal did not complete"
                );
            }
            assert!(
                combined.contains("CLI_A_PING_STATUS=Some(0)"),
                "the ping from A to B did not get through"
            );
            println!("TWO_NAT_PRODUCTION_OK");
        }
        "without_punch" => {
            assert!(
                !combined.contains("PROOF_TWO_NAT_OK"),
                "without the acceptor punch the traversal must not complete"
            );
            println!("TWO_NAT_WITHOUT_PUNCH_OK");
        }
        "wrong_mapped" => {
            assert!(
                !combined.contains("PROOF_TWO_NAT_OK"),
                "with the wrong mapped endpoint the traversal must not complete"
            );
            println!("TWO_NAT_WRONG_MAPPED_OK");
        }
        other_value => anyhow::bail!("unknown control: {other_value}"),
    }
    Ok(())
}
