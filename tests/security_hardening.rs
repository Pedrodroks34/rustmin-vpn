use rustmin_vpn::peer::direct_tcp::crc32_msb_first;
use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::transport::enet_adapter::EnetAdapter;
use rustmin_vpn::transport::enet_channel::EnetChannel;
use rustmin_vpn::transport::PeerTransport;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

struct Proxy {
    back: Arc<UdpSocket>,
    blocked: Arc<AtomicBool>,
}

async fn pair() -> (EnetChannel, EnetChannel, Proxy, SocketAddr) {
    let nonce = random_nonce().unwrap();
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = probe.local_addr().unwrap();
    drop(probe);
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let blocked = Arc::new(AtomicBool::new(false));
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    let entry = front.local_addr().unwrap();
    {
        let (front, back, blocked, client) =
            (front.clone(), back.clone(), blocked.clone(), client.clone());
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            loop {
                let Ok((n, from)) = front.recv_from(&mut b).await else {
                    continue;
                };
                *client.lock().unwrap() = Some(from);
                if !blocked.load(Ordering::SeqCst) {
                    let _ = back.send_to(&b[..n], server).await;
                }
            }
        });
    }
    {
        let (back, blocked) = (back.clone(), blocked.clone());
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            loop {
                let Ok((n, _)) = back.recv_from(&mut b).await else {
                    continue;
                };
                let to = *client.lock().unwrap();
                if let (Some(to), false) = (to, blocked.load(Ordering::SeqCst)) {
                    let _ = front.send_to(&b[..n], to).await;
                }
            }
        });
    }
    let (a, c) = tokio::join!(
        udp_direct_accept(server, 0, 0, 0, nonce),
        udp_direct_connect(entry, 0, 0, 0, nonce),
    );
    (a.unwrap(), c.unwrap(), Proxy { back, blocked }, server)
}

fn datagram(body: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 8];
    d[4..6].copy_from_slice(&0x8000u16.to_be_bytes());
    d[6..8].copy_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(body);
    let crc = crc32_msb_first(&d);
    d[..4].copy_from_slice(&crc.to_be_bytes());
    d
}

async fn survives(body: &[u8]) -> bool {
    let (mut server, mut client, proxy, addr) = pair().await;
    client.send(b"before".to_vec()).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), server.receive()).await;
    assert_eq!(got.unwrap().unwrap().payload, b"before");
    proxy.back.send_to(&datagram(body), addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = client.send(b"after".to_vec()).await;
    let after = tokio::time::timeout(Duration::from_secs(3), server.receive()).await;
    matches!(&after, Ok(Ok(p)) if p.payload == b"after")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_command_does_not_close_the_channel() {
    let mut fragment = vec![0x88u8, 0, 0, 2, 0, 2, 0, 1];
    for v in [2u32, 5, 10, 0] {
        fragment.extend_from_slice(&v.to_be_bytes());
    }
    fragment.push(b'x');
    let mut connect = vec![0x82u8, 0xff, 0, 1];
    connect.extend_from_slice(&[0u8; 32]);
    connect.extend_from_slice(&0xdead_beefu32.to_be_bytes());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("unknown command type", vec![0x0c, 0, 0, 0]),
        (
            "SEND_RELIABLE on channel 1",
            vec![0x86, 1, 0, 9, 0, 1, b'x'],
        ),
        ("SEND_FRAGMENT number >= count", fragment),
        ("CONNECT with another connect id", connect),
    ];
    let mut failed = Vec::new();
    for (name, body) in cases {
        if !survives(&body).await {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "closed by: {failed:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_link_does_not_deliver_queued_frames() {
    let (server, client, proxy, _) = pair().await;
    let (sr, sw) = EnetAdapter::new(server).split();
    let (cr, cw) = EnetAdapter::new(client).split();
    let args = |own: u64, peer: u64| PeerLinkParams {
        own_rid: own,
        peer_rid: peer,
        own_vip: [26, 0, 0, own as u8],
        peer_vip: [26, 0, 0, peer as u8],
        secret: PeerSecret::new(b"peer-test-secret-0123456789ab".to_vec()).unwrap(),
    };
    let (a, b) = tokio::join!(
        PeerLink::open(cr, cw, args(1, 2)),
        PeerLink::accept(sr, sw, args(2, 1)),
    );
    let (mut ours, mut revoked) = (a.unwrap(), b.unwrap());
    assert!(ours.enqueue(vec![1u8; 200]));
    assert!(revoked.receive_frame().await.is_some());
    proxy.blocked.store(true, Ordering::SeqCst);
    let mut queued = 0;
    let end = Instant::now() + Duration::from_millis(600);
    while Instant::now() < end {
        if ours.enqueue(vec![2u8; 1000]) {
            queued += 1;
        } else {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    ours.shutdown();
    drop(ours);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    proxy.blocked.store(false, Ordering::SeqCst);
    let mut late = 0;
    while let Ok(Some(_)) =
        tokio::time::timeout(Duration::from_secs(4), revoked.receive_frame()).await
    {
        late += 1;
    }
    assert!(queued > 0);
    assert_eq!(late, 0, "frames left after the link was dropped");
}

fn terminal_state(fd: i32) -> libc::termios {
    let mut state: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut state) }, 0);
    state
}

fn echo_is_on(fd: i32) -> bool {
    terminal_state(fd).c_lflag & libc::ECHO != 0
}

fn suspend_key(fd: i32) -> u8 {
    terminal_state(fd).c_cc[libc::VSUSP]
}

fn wait_for(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn a_signal_at_the_password_prompt_restores_the_echo() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Command, Stdio};
    const SIGNALS: [i32; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];
    for signal in SIGNALS {
        let (mut master, mut slave) = (0, 0);
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0);
        let (_master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        assert!(echo_is_on(slave.as_raw_fd()));
        let usual_suspend_key = suspend_key(slave.as_raw_fd());
        assert_ne!(usual_suspend_key, 0);
        let mut command = Command::new(env!("CARGO_BIN_EXE_rustmin"));
        // The prompt keeps a signal ignored if its caller ignored it, as under `nohup`.
        unsafe {
            command.pre_exec(|| {
                // SIGQUIT would leave a core file on the developer's machine.
                let none = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                libc::setrlimit(libc::RLIMIT_CORE, &none);
                for signal in SIGNALS {
                    libc::signal(signal, libc::SIG_DFL);
                }
                Ok(())
            });
        }
        let mut child = command
            .args(["join", "-n", "test-network"])
            .env("RUSTMIN_SOCKET", "/nonexistent/daemon.sock")
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let silent = wait_for(Duration::from_secs(10), || !echo_is_on(slave.as_raw_fd()));
        let suspend_key_at_the_prompt = suspend_key(slave.as_raw_fd());
        unsafe { libc::kill(child.id() as i32, signal) };
        let ended = wait_for(Duration::from_secs(10), || {
            child.try_wait().unwrap().is_some()
        });
        if !ended {
            child.kill().unwrap();
        }
        let status = child.wait().unwrap();
        assert!(silent, "the prompt never turned the echo off");
        assert_eq!(suspend_key_at_the_prompt, 0, "Ctrl+Z suspends the prompt");
        assert_eq!(status.signal(), Some(signal));
        assert!(echo_is_on(slave.as_raw_fd()), "echo is off after {signal}");
        assert_eq!(suspend_key(slave.as_raw_fd()), usual_suspend_key);
    }
}

/// `STATE_DIRECTORY` is one value for the whole process.
static STATE_DIRECTORY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_that_cannot_register_does_not_power_on() {
    use rustmin_vpn::daemon::ipc::{IpcCommand, IpcHandler, IpcResponse};
    let _state_directory = STATE_DIRECTORY.lock().await;
    let state = std::env::temp_dir().join(format!("rustmin-state-{}", std::process::id()));
    std::fs::create_dir_all(&state).unwrap();
    std::env::set_var("STATE_DIRECTORY", &state);
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    server.set_nonblocking(true).unwrap();
    let contacted = tokio::spawn(async move {
        let server = tokio::net::TcpListener::from_std(server).unwrap();
        server.accept().await.is_ok()
    });
    let mut config = rustmin_vpn::config::Config::default();
    config.server.address = "127.0.0.1".to_string();
    config.server.port = port;
    let daemon = rustmin_vpn::daemon::Daemon::new(config);
    let ctx = daemon.context();
    let answer = ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
    let vip = *ctx.virtual_ip.lock().await;
    let plane = ctx.plane.lock().await.is_some();
    let powered = ctx.connected.load(Ordering::SeqCst);
    ctx.handle(IpcCommand::SwitchPower { enable: false }).await;
    let _ = std::fs::remove_dir_all(&state);
    assert!(
        matches!(answer, IpcResponse::Error { code: 503, .. }),
        "{answer:?}"
    );
    assert!(vip.is_none() && !plane && !powered);
    let contacted = tokio::time::timeout(Duration::from_secs(1), contacted).await;
    assert!(contacted.unwrap().unwrap(), "no registration was attempted");
}

const ICMP_ERRORS: [(&str, u8, u8, u32); 9] = [
    ("port unreachable", 3, 3, 0),
    ("protocol unreachable", 3, 2, 0),
    ("administratively filtered", 3, 13, 0),
    ("time exceeded", 11, 0, 0),
    ("fragmentation needed", 3, 4, 1300),
    ("source route failed", 3, 5, 0),
    ("host unknown", 3, 7, 0),
    ("host isolated", 3, 8, 0),
    ("parameter problem", 12, 0, 0),
];

fn v4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => unreachable!(),
    }
}

fn icmp_error(kind: u8, code: u8, rest: u32, from: SocketAddr, to: SocketAddr) -> Vec<u8> {
    let (from, to) = (v4(from), v4(to));
    let mut quoted = vec![0u8; 36];
    quoted[0] = 0x45;
    quoted[2..4].copy_from_slice(&36u16.to_be_bytes());
    quoted[8] = 64;
    quoted[9] = 17;
    quoted[12..16].copy_from_slice(&from.ip().octets());
    quoted[16..20].copy_from_slice(&to.ip().octets());
    quoted[20..22].copy_from_slice(&from.port().to_be_bytes());
    quoted[22..24].copy_from_slice(&to.port().to_be_bytes());
    quoted[24..26].copy_from_slice(&16u16.to_be_bytes());
    let mut message = vec![kind, code, 0, 0];
    message.extend(rest.to_be_bytes());
    message.extend(quoted);
    let mut sum: u32 = message
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    message[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    message
}

#[tokio::test(flavor = "multi_thread")]
async fn no_icmp_error_closes_an_enet_channel() {
    let Ok(raw) = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::RAW,
        Some(socket2::Protocol::ICMPV4),
    ) else {
        eprintln!("SKIPPED: raw sockets need CAP_NET_RAW");
        return;
    };
    let mut closed = Vec::new();
    for (name, kind, code, rest) in ICMP_ERRORS {
        let nonce = random_nonce().unwrap();
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = probe.local_addr().unwrap();
        drop(probe);
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let entry = front.local_addr().unwrap();
        let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
        let to_server = {
            let (front, back, client) = (front.clone(), back.clone(), client.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((n, from)) = front.recv_from(&mut buf).await else {
                        continue;
                    };
                    *client.lock().unwrap() = Some(from);
                    let _ = back.send_to(&buf[..n], server).await;
                }
            })
        };
        let to_client = {
            let back = back.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((n, _)) = back.recv_from(&mut buf).await else {
                        continue;
                    };
                    let to = *client.lock().unwrap();
                    if let Some(to) = to {
                        let _ = front.send_to(&buf[..n], to).await;
                    }
                }
            })
        };
        let (accepted, connected) = tokio::join!(
            udp_direct_accept(server, 0, 0, 0, nonce),
            udp_direct_connect(entry, 0, 0, 0, nonce),
        );
        let (mut accepted, mut connected) = (accepted.unwrap(), connected.unwrap());
        connected.send(b"before".to_vec()).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), accepted.receive()).await;
        assert_eq!(first.unwrap().unwrap().payload, b"before");
        let message = icmp_error(kind, code, rest, server, back.local_addr().unwrap());
        let target: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
        raw.send_to(&message, &target.into()).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = connected.send(b"after".to_vec()).await;
        let second = tokio::time::timeout(Duration::from_secs(3), accepted.receive()).await;
        if !matches!(&second, Ok(Ok(packet)) if packet.payload == b"after") {
            closed.push(name);
        }
        to_server.abort();
        to_client.abort();
    }
    assert!(closed.is_empty(), "closed by: {closed:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_does_not_wait_for_a_registration() {
    use rustmin_vpn::daemon::ipc::{IpcClient, IpcCommand};
    let _state_directory = STATE_DIRECTORY.lock().await;
    let state = std::env::temp_dir().join(format!("rustmin-stop-{}", std::process::id()));
    std::fs::create_dir_all(&state).unwrap();
    std::env::set_var("STATE_DIRECTORY", &state);
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = rustmin_vpn::config::Config::default();
    config.server.address = "127.0.0.1".to_string();
    config.server.port = silent.local_addr().unwrap().port();
    let path = std::env::temp_dir().join(format!("rustmin-stop-{}.sock", std::process::id()));
    let mut daemon = rustmin_vpn::daemon::Daemon::new(config).with_ipc_socket(path.clone());
    daemon.start().await.unwrap();
    let client = tokio::spawn(async move {
        let mut client = IpcClient::connect(&path).await.unwrap();
        let _ = client
            .send_command(&IpcCommand::SwitchPower { enable: true })
            .await;
    });
    let (_held, _) = silent.accept().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let start = Instant::now();
    daemon.stop().await.unwrap();
    let stopped = start.elapsed();
    client.await.unwrap();
    let _ = std::fs::remove_dir_all(&state);
    assert!(stopped < Duration::from_secs(5), "stop took {stopped:?}");
}
