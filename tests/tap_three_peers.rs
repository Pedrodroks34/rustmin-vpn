use rustmin_vpn::daemon::ipc::{IpcClient, IpcCommand, IpcResponse};
use rustmin_vpn::daemon::Daemon;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::NodeAddr;
use rustmin_vpn::peer::secret::PeerSecret;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SECRET: &[u8] = b"secret-three-peers";
const RID_HUB: u64 = 940_001;
const RID_A: u64 = 940_002;
const RID_B: u64 = 940_003;
const VIP_HUB: [u8; 4] = [26, 100, 200, 1];
const VIP_A: [u8; 4] = [26, 100, 200, 2];
const VIP_B: [u8; 4] = [26, 100, 200, 3];
const TRANSPORT_HUB_A: &str = "10.99.1.1/24";
const TRANSPORT_A: &str = "10.99.1.2/24";
const TRANSPORT_HUB_B: &str = "10.99.2.1/24";
const TRANSPORT_B: &str = "10.99.2.2/24";

#[test]
fn tap_proof_three_peers_with_hub_daemon() {
    if std::env::var("THREE_PEER_ROLE").is_ok() {
        if !has_privilege() {
            println!("THREE_PEER SKIPPED: without CAP_NET_ADMIN");
            return;
        }
        if std::env::var("THREE_PEER_ROLE").as_deref() == Ok("hub") {
            child_hub();
        } else {
            child();
        }
        return;
    }
    if !has_privilege() {
        eprintln!("THREE_PEER SKIPPED: without CAP_NET_ADMIN");
        return;
    }
    parent();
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

fn ip_format(vip: [u8; 4]) -> String {
    vip.iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn vip_of(var: &str) -> [u8; 4] {
    std::env::var(var)
        .expect(var)
        .split(',')
        .map(|b| b.parse().expect("invalid octet"))
        .collect::<Vec<u8>>()
        .try_into()
        .expect("vip needs 4 octets")
}

fn vip_bytes(vip: [u8; 4]) -> String {
    vip.iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn proof_dir() -> PathBuf {
    let d = PathBuf::from("target/test-output/tap_three_peers");
    let _ = std::fs::create_dir_all(&d);
    d
}

fn notify(dir: &std::path::Path, mark: &str) {
    let _ = std::fs::write(dir.join(mark), "");
}

async fn wait_for_mark(dir: &std::path::Path, mark: &str, deadline: Duration) -> bool {
    let finish = Instant::now() + deadline;
    while Instant::now() < finish {
        if dir.join(mark).exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

fn child() {
    let role = std::env::var("THREE_PEER_ROLE").expect("role");
    let port: u16 = std::env::var("THREE_PEER_PORT")
        .expect("port")
        .parse()
        .expect("invalid port");
    let hub_address = std::env::var("THREE_PEER_HUB").expect("hub address");
    let own_rid: u64 = std::env::var("THREE_PEER_RID")
        .expect("rid")
        .parse()
        .expect("invalid rid");
    let rid_hub: u64 = std::env::var("THREE_PEER_RID_HUB")
        .expect("rid of the hub")
        .parse()
        .expect("invalid hub rid");
    let own_vip = vip_of("THREE_PEER_VIP");
    let vip_hub = vip_of("THREE_PEER_VIP_HUB");
    let veth = std::env::var("THREE_PEER_VETH").expect("veth");
    let transport = std::env::var("THREE_PEER_TRANSPORT").expect("transport");
    let _pid_file = std::env::var("THREE_PEER_PID").expect("pid file");
    let dir = proof_dir();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");

    rt.block_on(async move {
        wait_for_link(&veth).await;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", &veth, "up"],
            vec!["addr", "add", &transport, "dev", &veth],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let name = format!("rads{}", std::process::id() % 100_000);
        let tap =
            rustmin_vpn::tunnel::tap::LinuxTap::open(&name).expect("open the spoke's real TAP");
        configure_tap(&name, own_vip).await;
        let local_node = NodeAddr::new(rustmin_vpn::ethernet::mac_for_vip(own_vip), own_vip);
        let tap_local = std::sync::Arc::new(LocalTap {
            device: std::sync::Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Linux(tap)),
            mtu: 1500,
        });
        let plane = std::sync::Arc::new(DataPlane::new(local_node, own_rid, tap_local));

        wait_for_mark(
            &dir,
            &format!("hub_ready_{own_rid}"),
            Duration::from_secs(40),
        )
        .await;
        let destination = format!("{hub_address}:{port}");
        let stream = connect_with_wait(&destination)
            .await
            .expect("connect to the hub");
        let (r, w) = rustmin_vpn::peer::link::split_tcp(stream.into_std().expect("into_std"))
            .expect("split stream");
        let secret = PeerSecret::new(SECRET.to_vec()).expect("secret");
        plane
            .open_link(r, w, rid_hub, vip_hub, secret)
            .await
            .expect("handshake with the hub");
        let rid = plane.rids()[0];
        println!("SPOKE_READY rid={rid} role={role}");
        notify(&dir, &format!("spoke_ready_{own_rid}"));

        let connected = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let reader = plane.clone().spawn_tap_reader(connected);
        let _reader = reader;

        let spoke_deadline = Instant::now() + Duration::from_secs(180);
        while Instant::now() < spoke_deadline {
            let counters = plane.counters();
            let written = counters
                .frames_written
                .load(std::sync::atomic::Ordering::SeqCst);
            let _ = std::fs::write(dir.join(format!("written_{own_rid}")), written.to_string());
            if dir.join("end").exists() {
                println!("SPOKE_END rid={own_rid} written={written}");
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!("SPOKE_END_TIMEOUT rid={own_rid}");
    });
}

fn child_hub() {
    let port: u16 = std::env::var("THREE_PEER_PORT")
        .expect("port")
        .parse()
        .expect("invalid port");
    let socket = std::env::var("THREE_PEER_SOCKET").expect("socket");
    let veth_a = std::env::var("THREE_PEER_VETH").expect("veth A of the hub");
    let transport_a = std::env::var("THREE_PEER_TRANSPORT").expect("hub transport A");
    let veth_b = std::env::var("THREE_PEER_VETH2").expect("veth B of the hub");
    let transport_b = std::env::var("THREE_PEER_TRANSPORT2").expect("hub transport B");
    let dir = proof_dir();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");

    rt.block_on(async move {
        wait_for_link(&veth_a).await;
        wait_for_link(&veth_b).await;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", &veth_a, "up"],
            vec!["addr", "add", &transport_a, "dev", &veth_a],
            vec!["link", "set", &veth_b, "up"],
            vec!["addr", "add", &transport_b, "dev", &veth_b],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut daemon = Daemon::new(rustmin_vpn::config::Config::default());
        daemon = daemon.with_ipc_socket(PathBuf::from(&socket));
        daemon
            .context()
            .manual_links_enabled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        *daemon.context().forced_identity.lock().await =
            Some(rustmin_vpn::client::identity::DeviceIdentity {
                rid: RID_HUB,
                vip: VIP_HUB,
                server: [127, 0, 0, 1],
                name: "hub-three-peer".to_string(),
                companion: [1; 16],
                credential: SECRET.to_vec(),
                legacy_credential: None,
            });
        daemon.start().await.expect("start the daemon");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut client_conn = IpcClient::connect(&socket).await.expect("IPC client");

        match client_conn
            .send_command(&IpcCommand::SwitchPower { enable: true })
            .await
        {
            Ok(IpcResponse::Success { message }) => println!("HUB SwitchPower: {message}"),
            Ok(other_value) => panic!("SwitchPower of the hub returned {other_value:?}"),
            Err(e) => panic!("hub SwitchPower failed: {e}"),
        }

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let state = client_conn
                .send_command(&IpcCommand::DataPlaneStatus)
                .await
                .expect("EstadoPlano");
            match state {
                IpcResponse::DataPlaneStatus { tap, own_rid, .. } => {
                    println!("HUB plane tap={tap} own_rid={own_rid}");
                    break;
                }
                IpcResponse::Error { code, message } => {
                    if Instant::now() >= deadline {
                        panic!("the hub plane did not come up: {code} {message}");
                    }
                }
                other_value => panic!("unexpected EstadoPlano response: {other_value:?}"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let address = format!("0.0.0.0:{port}");
        let response = client_conn
            .send_command(&IpcCommand::OpenPeerLink {
                addr: address.clone(),
                rid: RID_A,
                own_rid: RID_HUB,
                vip: VIP_A,
                secret: SECRET.to_vec(),
                listen: true,
            })
            .await
            .expect("ConectarPar A");
        println!("HUB listens to A: {response:?}");
        notify(&dir, &format!("hub_ready_{RID_A}"));

        wait_for_mark(
            &dir,
            &format!("spoke_ready_{RID_A}"),
            Duration::from_secs(40),
        )
        .await;
        plane_has_peer(&mut client_conn, RID_A, Duration::from_secs(20)).await;

        let response = client_conn
            .send_command(&IpcCommand::OpenPeerLink {
                addr: address.clone(),
                rid: RID_B,
                own_rid: RID_HUB,
                vip: VIP_B,
                secret: SECRET.to_vec(),
                listen: true,
            })
            .await
            .expect("ConectarPar B");
        println!("HUB listens to B: {response:?}");
        notify(&dir, &format!("hub_ready_{RID_B}"));

        wait_for_mark(
            &dir,
            &format!("spoke_ready_{RID_B}"),
            Duration::from_secs(40),
        )
        .await;
        plane_has_peer(&mut client_conn, RID_B, Duration::from_secs(20)).await;

        let rids = match client_conn
            .send_command(&IpcCommand::DataPlaneStatus)
            .await
            .expect("state")
        {
            IpcResponse::DataPlaneStatus { links, .. } => {
                links.iter().map(|p| p.rid).collect::<Vec<_>>()
            }
            other_value => panic!("unexpected response: {other_value:?}"),
        };
        println!("HUB peers in the plane: {rids:?}");
        let mut ordered = rids.clone();
        ordered.sort();
        assert_eq!(
            ordered,
            vec![RID_A, RID_B],
            "both inbound peers in the same plane"
        );
        print_measurements(&mut client_conn, "BEFORE_PING").await;

        let target_a = ip_format(VIP_A);
        let outbound = Command::new("ping")
            .args(["-c", "5", "-W", "5", "-i", "0.4", &target_a])
            .output()
            .expect("ping A");
        let text = String::from_utf8_lossy(&outbound.stdout).to_string();
        println!("PING_A {text}");
        print_measurements(&mut client_conn, "AFTER_PING_A").await;
        assert!(
            outbound.status.success(),
            "the ping to spoke A did not cross the plane:\n{text}"
        );
        tokio::time::sleep(Duration::from_millis(600)).await;
        let written_a = read_counter(&dir, RID_A);
        let written_b = read_counter(&dir, RID_B);
        println!("AFTER_PING_A written_A={written_a} written_B={written_b}");
        assert!(
            written_a > 0,
            "spoke A should have received frames through the TAP"
        );
        assert_eq!(
            written_b, 0,
            "isolation: while only A is pinged, B's TAP gets no frames"
        );

        let before_a = written_a;
        let target_b = ip_format(VIP_B);
        let outbound = Command::new("ping")
            .args(["-c", "5", "-W", "5", "-i", "0.4", &target_b])
            .output()
            .expect("ping B");
        let text = String::from_utf8_lossy(&outbound.stdout).to_string();
        println!("PING_B {text}");
        assert!(
            outbound.status.success(),
            "the ping to spoke B did not cross the plane:\n{text}"
        );
        tokio::time::sleep(Duration::from_millis(600)).await;
        let written_a2 = read_counter(&dir, RID_A);
        let written_b2 = read_counter(&dir, RID_B);
        println!("AFTER_PING_B written_A={written_a2} written_B={written_b2}");
        assert_eq!(
            written_a2, before_a,
            "spoke A must not receive anything more"
        );
        assert!(
            written_b2 > 0,
            "spoke B should have received frames through the TAP"
        );

        notify(&dir, "end");
        daemon.stop().await.expect("stop the daemon");
        println!("HUB_DONE");
    });
}

async fn print_measurements(client_conn: &mut IpcClient, label: &str) {
    if let Ok(IpcResponse::DataPlaneStatus {
        frames_read,
        frames_written,
        frames_dispatched,
        invalid_frames,
        link_drops,
        tap_drops,
        ..
    }) = client_conn.send_command(&IpcCommand::DataPlaneStatus).await
    {
        println!(
            "MEASURED {label}: read={frames_read} written={frames_written} \
             dispatched={frames_dispatched} invalid={invalid_frames} \
             dropped_peer={link_drops} dropped_tap={tap_drops}"
        );
    }
}

async fn plane_has_peer(client_conn: &mut IpcClient, rid: u64, deadline: Duration) {
    let finish = Instant::now() + deadline;
    loop {
        if let Ok(IpcResponse::DataPlaneStatus { links, .. }) =
            client_conn.send_command(&IpcCommand::DataPlaneStatus).await
        {
            if links.iter().any(|p| p.rid == rid) {
                return;
            }
        }
        if Instant::now() >= finish {
            panic!("peer {rid} did not appear in the hub plane");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn read_counter(dir: &std::path::Path, rid: u64) -> u64 {
    std::fs::read_to_string(dir.join(format!("written_{rid}")))
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0)
}

async fn connect_with_wait(destination: &str) -> std::io::Result<tokio::net::TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match tokio::net::TcpStream::connect(destination).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(e);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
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

fn spawn_side(
    exe: &std::path::Path,
    role: &str,
    pid_file: &std::path::Path,
    veth: &str,
    transport: &str,
    own_rid: u64,
    other_rid: u64,
    own_vip: [u8; 4],
    other_vip: [u8; 4],
    port: u16,
    socket: &str,
    hub_address: &str,
) -> std::process::Child {
    let script = format!(
        "echo $$ > {pid}; exec {exe} --nocapture --test-threads=1 tap_proof_three_peers_with_hub_daemon",
        pid = pid_file.display(),
        exe = exe.display()
    );
    Command::new("unshare")
        .args(["--net", "--fork", "bash", "-c", &script])
        .env("THREE_PEER_ROLE", role)
        .env("THREE_PEER_PORT", port.to_string())
        .env("THREE_PEER_HUB", hub_address)
        .env("THREE_PEER_RID", own_rid.to_string())
        .env("THREE_PEER_RID_HUB", other_rid.to_string())
        .env("THREE_PEER_VIP", vip_bytes(own_vip))
        .env("THREE_PEER_VIP_HUB", vip_bytes(other_vip))
        .env("THREE_PEER_VETH", veth)
        .env("THREE_PEER_TRANSPORT", transport)
        .env("THREE_PEER_VETH2", "vethqb2")
        .env("THREE_PEER_TRANSPORT2", TRANSPORT_HUB_B)
        .env("THREE_PEER_PID", pid_file.display().to_string())
        .env("THREE_PEER_SOCKET", socket)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn side")
}

fn wait_for_pid(file: &PathBuf) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(txt) = std::fs::read_to_string(file) {
            if let Ok(pid) = txt.trim().parse::<u32>() {
                return pid;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!(
        "the child did not publish its PID within 20 s ({})",
        file.display()
    );
}

fn parent() {
    let exe = std::env::current_exe().expect("current_exe");
    let dir = proof_dir();
    for mark in [
        &format!("hub_ready_{RID_A}"),
        &format!("hub_ready_{RID_B}"),
        "end",
    ] {
        let _ = std::fs::remove_file(dir.join(mark));
    }
    for rid in [RID_A, RID_B] {
        let _ = std::fs::remove_file(dir.join(format!("written_{rid}")));
        let _ = std::fs::remove_file(dir.join(format!("spoke_ready_{rid}")));
    }

    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let socket = dir.join("hub.sock");
    let _ = std::fs::remove_file(&socket);

    for veth_end in ["vethqa1", "vethqb1"] {
        let _ = Command::new("ip").args(["link", "del", veth_end]).output();
    }
    let a = Command::new("ip")
        .args([
            "link", "add", "vethqa1", "type", "veth", "peer", "name", "vethqa2",
        ])
        .output()
        .expect("create veth A");
    assert!(a.status.success(), "create veth pair A");
    let b = Command::new("ip")
        .args([
            "link", "add", "vethqb1", "type", "veth", "peer", "name", "vethqb2",
        ])
        .output()
        .expect("create veth B");
    assert!(b.status.success(), "create veth pair B");

    let pid_hub = dir.join("pid_hub.txt");
    let pid_a = dir.join("pid_a.txt");
    let pid_b = dir.join("pid_b.txt");
    for file in [&pid_hub, &pid_a, &pid_b] {
        let _ = std::fs::remove_file(file);
    }

    let socket_str = socket.to_str().expect("socket path").to_string();
    let hub = spawn_side(
        &exe,
        "hub",
        &pid_hub,
        "vethqa2",
        TRANSPORT_HUB_A,
        RID_HUB,
        RID_A,
        VIP_HUB,
        VIP_A,
        port,
        &socket_str,
        "10.99.1.1",
    );
    let hub_pid = wait_for_pid(&pid_hub);
    for (veth_end, netns) in [("vethqa2", hub_pid), ("vethqb2", hub_pid)] {
        let moved = Command::new("ip")
            .args(["link", "set", veth_end, "netns", &netns.to_string()])
            .output()
            .expect("move the end of the hub");
        assert!(
            moved.status.success(),
            "move {veth_end} to the hub: {}",
            String::from_utf8_lossy(&moved.stderr)
        );
    }

    let spoke_a = spawn_side(
        &exe,
        "spoke",
        &pid_a,
        "vethqa1",
        TRANSPORT_A,
        RID_A,
        RID_HUB,
        VIP_A,
        VIP_HUB,
        port,
        &socket_str,
        "10.99.1.1",
    );
    let pid_a_ns = wait_for_pid(&pid_a);
    let moved_a = Command::new("ip")
        .args(["link", "set", "vethqa1", "netns", &pid_a_ns.to_string()])
        .output()
        .expect("move vethqa1");
    assert!(
        moved_a.status.success(),
        "move vethqa1: {}",
        String::from_utf8_lossy(&moved_a.stderr)
    );

    let spoke_b = spawn_side(
        &exe,
        "spoke",
        &pid_b,
        "vethqb1",
        TRANSPORT_B,
        RID_B,
        RID_HUB,
        VIP_B,
        VIP_HUB,
        port,
        &socket_str,
        "10.99.2.1",
    );
    let pid_b_ns = wait_for_pid(&pid_b);
    let moved_b = Command::new("ip")
        .args(["link", "set", "vethqb1", "netns", &pid_b_ns.to_string()])
        .output()
        .expect("move vethqb1");
    assert!(
        moved_b.status.success(),
        "move vethqb1: {}",
        String::from_utf8_lossy(&moved_b.stderr)
    );

    let mut log_text = String::new();
    let mut children: Vec<(&str, std::process::Child)> =
        vec![("hub", hub), ("spokeA", spoke_a), ("spokeB", spoke_b)];
    while !children.is_empty() {
        let mut i = 0usize;
        while i < children.len() {
            let closed = matches!(children[i].1.try_wait(), Ok(Some(_)));
            if !closed {
                i += 1;
                continue;
            }
            let (name, child) = children.remove(i);
            let text = match child.wait_with_output() {
                Ok(outbound) => {
                    let t = String::from_utf8_lossy(&outbound.stdout).to_string();
                    println!("--- child {name} status={:?} ---\n{t}", outbound.status);
                    assert!(
                        outbound.status.success(),
                        "child {name} failed: {:?}\n{t}",
                        outbound.status
                    );
                    t
                }
                Err(e) => {
                    println!("--- child {name} left no readable output: {e} ---");
                    String::new()
                }
            };
            log_text.push_str(&text);
            notify(&dir, "end");
        }
        if !children.is_empty() {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    for mark in ["HUB_DONE", "SPOKE_END", "PING_A", "PING_B"] {
        assert!(log_text.contains(mark), "missing {mark} in the log");
    }
    assert!(
        log_text.matches("SPOKE_END").count() >= 2,
        "both spokes must finish"
    );
    assert!(
        log_text.contains("written_B=0"),
        "isolation measurement missing"
    );
    for veth_end in ["vethqa1", "vethqb1"] {
        let _ = Command::new("ip").args(["link", "del", veth_end]).output();
    }
    println!("PROOF THREE PEERS DONE");
}
