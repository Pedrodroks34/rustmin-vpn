use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::NodeAddr;
use rustmin_vpn::peer::secret::PeerSecret;

const SECRET: &[u8] = b"secret-new-connection";
const RID_A: u64 = 5_000_001;
const RID_B: u64 = 5_000_002;
const VIP_A: [u8; 4] = [26, 0, 0, 1];
const VIP_B: [u8; 4] = [26, 0, 0, 2];
const TRANSPORT_A: &str = "10.99.0.1/24";
const TRANSPORT_B: &str = "10.99.0.2/24";

#[test]
fn tap_to_tap_proof_two_namespaces() {
    if std::env::var("TAP_PROOF_ROLE").is_ok() {
        if !has_privilege() {
            println!("TAP_PROOF SKIPPED: without CAP_NET_ADMIN");
            return;
        }
        child();
        return;
    }
    if !has_privilege() {
        eprintln!(
            "TAP_PROOF SKIPPED: without CAP_NET_ADMIN (use unshare --user --map-root-user --net)"
        );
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

fn child() {
    let role = std::env::var("TAP_PROOF_ROLE").expect("TAP_PROOF_ROLE");
    let port: u16 = std::env::var("TAP_PROOF_PORT")
        .expect("TAP_PROOF_PORT")
        .parse()
        .expect("invalid port");
    let peer_address = std::env::var("TAP_PROOF_PEER").expect("TAP_PROOF_PEER");
    let own_rid: u64 = std::env::var("TAP_PROOF_RID")
        .expect("rid")
        .parse()
        .expect("invalid rid");
    let other_rid: u64 = std::env::var("TAP_PROOF_OTHER_RID")
        .expect("other rid")
        .parse()
        .expect("invalid other rid");
    let own_vip = vip_of("TAP_PROOF_VIP");
    let other_vip = vip_of("TAP_PROOF_OTHER_VIP");
    let veth = std::env::var("TAP_PROOF_VETH").expect("TAP_PROOF_VETH");
    let own_transport = std::env::var("TAP_PROOF_TRANSPORT").expect("TAP_PROOF_TRANSPORT");
    let pid_dir = std::env::var("TAP_PROOF_DIR").ok();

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
            vec!["addr", "add", &own_transport, "dev", &veth],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let name = format!("radt{}", std::process::id() % 100_000);
        let tap = rustmin_vpn::tunnel::tap::LinuxTap::open(&name).expect("open real TAP");
        configure_tap(&name, own_vip).await;

        let local_node = NodeAddr::new(rustmin_vpn::ethernet::mac_for_vip(own_vip), own_vip);
        let tap_local = std::sync::Arc::new(LocalTap {
            device: std::sync::Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Linux(tap)),
            mtu: 1500,
        });
        let plane = std::sync::Arc::new(DataPlane::new(local_node, own_rid, tap_local));

        let destination = format!("{peer_address}:{port}");
        let (reader, writer) = if role == "acceptor" {
            let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
                .await
                .expect("bind");
            notify_ready(pid_dir.as_deref(), "acceptor");
            println!("ACCEPTOR listening {destination}");
            let (stream, origin_addr) = listener.accept().await.expect("accept");
            println!("ACCEPTOR connection from {origin_addr}");
            rustmin_vpn::peer::link::split_tcp(stream.into_std().expect("into_std")).expect("split")
        } else {
            wait_ready(pid_dir.as_deref(), "acceptor").await;
            let stream = connect_with_wait(&destination).await.expect("connect");
            println!("OPENER connected to {destination}");
            rustmin_vpn::peer::link::split_tcp(stream.into_std().expect("into_std")).expect("split")
        };

        let secret = PeerSecret::new(SECRET.to_vec()).expect("secret");
        let rid = if role == "acceptor" {
            plane
                .accept_link(reader, writer, other_rid, other_vip, secret)
                .await
                .expect("accept peer")
        } else {
            plane
                .open_link(reader, writer, other_rid, other_vip, secret)
                .await
                .expect("open peer")
        };
        let view = plane.view(rid).expect("view of the peer");
        println!(
            "HANDSHAKE_OK rid={rid} mac_peer={:02x?} version={}",
            view.peer_mac, view.version
        );
        assert_eq!(
            view.peer_mac,
            rustmin_vpn::ethernet::mac_for_vip(other_vip),
            "the MAC of the peer must be 02:1a ‖ its VIP"
        );

        let connected = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let reader = plane.clone().spawn_tap_reader(connected);

        if role == "acceptor" {
            println!("ACCEPTOR_READY");
            let _reader = reader;
            tokio::time::sleep(Duration::from_secs(30)).await;
            println!("DONE");
            return;
        }

        let start = Instant::now();
        let target = format!(
            "{}.{}.{}.{}",
            other_vip[0], other_vip[1], other_vip[2], other_vip[3]
        );
        let outbound = Command::new("ping")
            .args(["-c", "5", "-W", "5", "-i", "0.4", &target])
            .output()
            .expect("ping");
        let ms = start.elapsed().as_millis();
        let text = String::from_utf8_lossy(&outbound.stdout).to_string();
        println!("PING_STATUS={:?}", outbound.status.code());
        println!("{text}");
        assert!(
            outbound.status.success(),
            "the ping did not cross the data plane:\n{text}"
        );
        let ipv6 = std::net::Ipv6Addr::from(rustmin_vpn::ethernet::ipv6_for_vip(other_vip));
        let outbound = Command::new("ping")
            .args(["-c", "3", "-W", "5", "-i", "0.4", "-s", "3000"])
            .arg(ipv6.to_string())
            .output()
            .expect("ping");
        assert!(
            outbound.status.success(),
            "IPv6 did not cross the data plane:\n{}",
            String::from_utf8_lossy(&outbound.stdout)
        );
        let refused = || {
            let frames = &plane.counters().invalid_frames;
            frames.load(std::sync::atomic::Ordering::SeqCst)
        };
        let before = refused();
        let false_address = "fdfd::1a00:63";
        let added = Command::new("ip")
            .args(["address", "add", &format!("{false_address}/64"), "dev"])
            .args([name.as_str(), "nodad"])
            .status()
            .expect("ip");
        assert!(added.success());
        let outbound = Command::new("ping")
            .args(["-c", "2", "-W", "1", "-i", "0.4", "-I", false_address])
            .arg(ipv6.to_string())
            .output()
            .expect("ping");
        assert!(
            !outbound.status.success(),
            "an address of another device crossed the data plane"
        );
        assert!(refused() > before, "the frame must be refused, not lost");
        let counters = plane.counters();
        let read = counters
            .frames_read
            .load(std::sync::atomic::Ordering::SeqCst);
        let written = counters
            .frames_written
            .load(std::sync::atomic::Ordering::SeqCst);
        let dispatched = counters
            .frames_dispatched
            .load(std::sync::atomic::Ordering::SeqCst);
        let invalid = counters
            .invalid_frames
            .load(std::sync::atomic::Ordering::SeqCst);
        println!(
            "MEASURED read={read} written={written} dispatched={dispatched} invalid={invalid}"
        );
        assert!(read > 0, "the TAP reader read no frame");
        assert!(dispatched > 0, "no frame was dispatched to the peer");
        assert!(written > 0, "no frame came back to the local TAP");
        assert!(
            invalid < read,
            "every frame read was rejected: classification is wrong"
        );
        println!("PROOF_OK ms={ms}");
        println!("DONE");
    });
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

fn notify_ready(dir: Option<&str>, side: &str) {
    if let Some(dir) = dir {
        let _ = std::fs::write(format!("{dir}/ready_{side}"), "");
    }
}

async fn wait_ready(dir: Option<&str>, side: &str) {
    let Some(dir) = dir else { return };
    let file = format!("{dir}/ready_{side}");
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if std::path::Path::new(&file).exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("side {side} was not ready within 20 s ({file})");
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
    use rustmin_vpn::tunnel::netlink::InterfaceConfigurator;
    for add in [true, true, false, false, true] {
        InterfaceConfigurator::change_ipv6(name, vip, add).expect("IPv6 address");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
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

fn parent() {
    let exe = std::env::current_exe().expect("current_exe");
    std::fs::create_dir_all("target/test-output/tap_two_namespaces")
        .expect("create target/test-output/tap_two_namespaces");
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };

    let _ = Command::new("ip").args(["link", "del", "vethpa"]).output();
    let veth = Command::new("ip")
        .args([
            "link", "add", "vethpa", "type", "veth", "peer", "name", "vethpb",
        ])
        .output()
        .expect("create veth");
    assert!(veth.status.success(), "create the veth pair");

    let dir = PathBuf::from("target/test-output/tap_two_namespaces");
    let pid_a = dir.join("pid_a.txt");
    let pid_b = dir.join("pid_b.txt");
    let _ = std::fs::remove_file(&pid_a);
    let _ = std::fs::remove_file(&pid_b);

    let start = Instant::now();
    let proof_dir = "target/test-output/tap_two_namespaces";
    let _ = std::fs::remove_file(format!("{proof_dir}/ready_acceptor"));
    let is_acceptor = spawn_side(
        &exe,
        "acceptor",
        &pid_b,
        proof_dir,
        "vethpb",
        TRANSPORT_B,
        RID_B,
        RID_A,
        VIP_B,
        VIP_A,
        port,
    );
    let opener = spawn_side(
        &exe,
        "opener",
        &pid_a,
        proof_dir,
        "vethpa",
        TRANSPORT_A,
        RID_A,
        RID_B,
        VIP_A,
        VIP_B,
        port,
    );

    for (pid_file, veth_end) in [(&pid_b, "vethpb"), (&pid_a, "vethpa")] {
        let pid = wait_for_pid(pid_file);
        let moved = Command::new("ip")
            .args(["link", "set", veth_end, "netns", &pid.to_string()])
            .output()
            .expect("move veth");
        assert!(
            moved.status.success(),
            "move {veth_end} to netns {pid}: {}",
            String::from_utf8_lossy(&moved.stderr)
        );
    }
    println!("PARENT veth handed out port={port}");

    let mut log_text = String::new();
    for (name, child) in [("acceptor", is_acceptor), ("opener", opener)] {
        let outbound = child.wait_with_output().expect("wait");
        let text = String::from_utf8_lossy(&outbound.stdout).to_string();
        println!("--- child {name} status={:?} ---\n{text}", outbound.status);
        assert!(
            outbound.status.success(),
            "child {name} failed: {:?}\n{text}",
            outbound.status
        );
        log_text.push_str(&text);
    }

    for mark in ["HANDSHAKE_OK", "PROOF_OK", "DONE"] {
        assert!(log_text.contains(mark), "missing {mark} in the log");
    }
    assert!(
        log_text.matches("DONE").count() >= 2,
        "both sides must finish (seen {})",
        log_text.matches("DONE").count()
    );
    let _ = Command::new("ip").args(["link", "del", "vethpa"]).output();
    println!("PROOF TAP TO TAP DONE ms={}", start.elapsed().as_millis());
}

fn spawn_side(
    exe: &std::path::Path,
    role: &str,
    pid_file: &std::path::Path,
    dir: &str,
    veth: &str,
    transport: &str,
    own_rid: u64,
    other_rid: u64,
    own_vip: [u8; 4],
    other_vip: [u8; 4],
    port: u16,
) -> std::process::Child {
    let script = format!(
        "echo $$ > {pid}; exec {exe} --nocapture --test-threads=1 tap_to_tap_proof_two_namespaces",
        pid = pid_file.display(),
        exe = exe.display()
    );
    Command::new("unshare")
        .args(["--net", "--fork", "bash", "-c", &script])
        .env("TAP_PROOF_ROLE", role)
        .env("TAP_PROOF_PORT", port.to_string())
        .env("TAP_PROOF_PEER", "10.99.0.2")
        .env("TAP_PROOF_RID", own_rid.to_string())
        .env("TAP_PROOF_OTHER_RID", other_rid.to_string())
        .env("TAP_PROOF_VIP", vip_bytes(own_vip))
        .env("TAP_PROOF_OTHER_VIP", vip_bytes(other_vip))
        .env("TAP_PROOF_VETH", veth)
        .env("TAP_PROOF_TRANSPORT", transport)
        .env("TAP_PROOF_DIR", dir)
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

fn vip_bytes(vip: [u8; 4]) -> String {
    vip.iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(",")
}
