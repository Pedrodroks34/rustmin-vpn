use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::transport::PeerTransport;
use rustmin_vpn::Result;
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const INITIATOR_FRAME: &[u8] = b"FRAME-VIA-NAT-0123456789";
const ACCEPTOR_FRAME: &[u8] = b"FRAME-BACK-VIA-NAT-9876543210";
const DEADLINE: Duration = Duration::from_secs(25);
const PRIVATE_IP: &str = "10.99.5.2";
const NAT_PRIVATE_IP: &str = "10.99.5.1";
const EXTERNAL_IP: &str = "203.0.113.1";
const OUTSIDE_EXTERNAL_IP: &str = "203.0.113.2";
const ACCEPTOR_PORT: u16 = 45100;
const VETH_CLI: &str = "natclient";
const VETH_NAT: &str = "natinner";
const VETH_OUTSIDE: &str = "natoutside";
const VETH_MIDDLE: &str = "natmiddle";
const DIR: &str = "target/test-output/udp_punch";

#[test]
fn udp_punch_through_stateful_nat() {
    if std::env::var("NAT_ROLE").is_ok() {
        if !has_privilege() {
            println!("NAT_PUNCH SKIPPED: without CAP_NET_ADMIN");
            return;
        }
        child();
        return;
    }
    if !has_privilege() {
        eprintln!("NAT_PUNCH SKIPPED: without CAP_NET_ADMIN");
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
    let role = std::env::var("NAT_ROLE").expect("role");
    let pid_file = std::env::var("NAT_PID").expect("pid file");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime");

    rt.block_on(async move {
        if role == "nat" {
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
            println!("NAT_READY");
            let nat_rules = Command::new("iptables")
                .args(["-t", "nat", "-L", "POSTROUTING", "-n"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            println!("NAT_RULES\n{nat_rules}");
            let fwd = Command::new("iptables")
                .args(["-L", "FORWARD", "-n"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            println!("NAT_FORWARD\n{fwd}");
            let routes = Command::new("ip")
                .args(["route"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            println!("NAT_ROUTES\n{routes}");
            let deadline = Instant::now() + Duration::from_secs(120);
            while Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            println!("NAT_END");
            return;
        }

        wait_for_link(VETH_CLI).await;
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "set", VETH_CLI, "up"],
            vec!["addr", "add", &format!("{PRIVATE_IP}/24"), "dev", VETH_CLI],
            vec!["route", "add", "default", "via", NAT_PRIVATE_IP],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        let nonce: u16 = std::env::var("NAT_NONCE")
            .expect("nonce compartilhado")
            .parse()
            .expect("invalid nonce");
        let destination = format!("{OUTSIDE_EXTERNAL_IP}:{ACCEPTOR_PORT}");
        let connected = tokio::time::timeout(
            DEADLINE,
            udp_direct_connect(destination.parse().expect("destination"), 0, 0, 0, nonce),
        )
        .await
        .expect("initiator deadline")
        .expect("udp_direct_connect failed through the NAT");
        println!("DIALER_READY through NAT destination={destination}");
        permute_frames(connected, INITIATOR_FRAME, ACCEPTOR_FRAME).await;
        let _ = pid_file;
    });
}

async fn permute_frames(mut channel: impl PeerTransport, my: &[u8], from_other: &[u8]) {
    channel.send(my.to_vec()).await.expect("send");
    let came = tokio::time::timeout(DEADLINE, channel.receive())
        .await
        .expect("delivery deadline through the NAT")
        .expect("delivery failed");
    assert_eq!(
        came.payload, from_other,
        "the frame must come back byte for byte through the NAT"
    );
    println!("FRAME_OK bytes={}", came.payload.len());
}

async fn outside_acceptor(shutdown: Arc<AtomicBool>, nonce: u16) -> Result<()> {
    let listen_socket: std::net::SocketAddr = format!("{OUTSIDE_EXTERNAL_IP}:{ACCEPTOR_PORT}")
        .parse()
        .expect("acceptor address");
    let probe = UdpSocket::bind(listen_socket);
    match &probe {
        Ok(s) => println!("PROBE_OK {}", s.local_addr().unwrap()),
        Err(e) => println!("PROBE_FAILURE {e}"),
    }
    drop(probe);
    let accepted = tokio::time::timeout(DEADLINE, udp_direct_accept(listen_socket, 0, 0, 0, nonce))
        .await
        .map_err(|_| {
            anyhow::anyhow!("acceptor deadline: the punch did not arrive through the NAT")
        })?
        .map_err(|e| anyhow::anyhow!("udp_direct_accept failed: {e}"))?;
    println!("ACCEPTOR_READY listen={listen_socket}");
    let mut channel = accepted;
    let came = tokio::time::timeout(DEADLINE, channel.receive())
        .await
        .map_err(|_| anyhow::anyhow!("receive deadline"))?
        .map_err(|e| anyhow::anyhow!("receive failed: {e}"))?;
    println!("ACCEPTOR_FRAME {} bytes", came.payload.len());
    channel
        .send(ACCEPTOR_FRAME.to_vec())
        .await
        .map_err(|e| anyhow::anyhow!("return: {e}"))?;
    while !shutdown.load(Ordering::SeqCst) {
        if channel.receive().await.is_err() {
            break;
        }
    }
    Ok(())
}

async fn wait_for_link(veth: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < deadline {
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

fn parent() {
    let dir = std::path::PathBuf::from(DIR);
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join("port_acceptor"), format!("{ACCEPTOR_PORT}\n"));
    for veth_end in [VETH_NAT, VETH_CLI, VETH_OUTSIDE, VETH_MIDDLE] {
        let _ = Command::new("ip").args(["link", "del", veth_end]).output();
    }
    let created = Command::new("ip")
        .args([
            "link", "add", VETH_NAT, "type", "veth", "peer", "name", VETH_CLI,
        ])
        .output()
        .expect("create the client veth pair");
    assert!(created.status.success(), "create the client veth pair");
    let created2 = Command::new("ip")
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
        .expect("create the middle veth pair");
    assert!(created2.status.success(), "create the middle veth pair");

    let came_up = Command::new("ip")
        .args([
            "addr",
            "add",
            &format!("{OUTSIDE_EXTERNAL_IP}/24"),
            "dev",
            VETH_MIDDLE,
        ])
        .output()
        .expect("middle address");
    assert!(came_up.status.success(), "outside address");
    let _ = Command::new("ip")
        .args(["link", "set", VETH_MIDDLE, "up"])
        .output();

    let nonce = random_nonce().expect("proof nonce");
    let nat = spawn_side("nat", &dir.join("nat"), nonce);
    let cli = spawn_side("cli", &dir.join("cli"), nonce);
    let pid_nat = wait_for_pid(&dir.join("nat").join("pid"));
    let pid_cli = wait_for_pid(&dir.join("cli").join("pid"));

    let moved = Command::new("ip")
        .args(["link", "set", VETH_CLI, "netns", &pid_cli.to_string()])
        .output()
        .expect("move the end of the client");
    if !moved.status.success() {
        eprintln!(
            "moving natclient to {} failed: {}",
            pid_cli,
            String::from_utf8_lossy(&moved.stderr)
        );
    }
    assert!(moved.status.success(), "move the end of the client");
    let moved2 = Command::new("ip")
        .args(["link", "set", VETH_NAT, "netns", &pid_nat.to_string()])
        .output()
        .expect("move the end of the NAT");
    assert!(moved2.status.success(), "move the end of the NAT");
    let moved3 = Command::new("ip")
        .args(["link", "set", VETH_OUTSIDE, "netns", &pid_nat.to_string()])
        .output()
        .expect("move the outside end");
    assert!(moved3.status.success(), "move the outside end");

    std::thread::sleep(Duration::from_millis(600));
    let capture = Command::new("tcpdump")
        .args([
            "-i",
            VETH_MIDDLE,
            "-c",
            "30",
            "-w",
            &format!("{DIR}/outside.pcap"),
            "udp",
            "port",
            &ACCEPTOR_PORT.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let _ = capture;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("runtime of the parent");
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let finish = Arc::clone(&shutdown);
    let outside_nonce = nonce;
    let is_acceptor = rt.spawn(async move {
        let _ = outside_acceptor(finish, outside_nonce).await;
    });

    let mut log_text = String::new();
    for (name, child) in [("nat", nat), ("cli", cli)] {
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
    shutdown.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = rt.block_on(async { tokio::time::timeout(Duration::from_secs(3), is_acceptor).await });

    for mark in ["NAT_READY", "DIALER_READY", "FRAME_OK"] {
        assert!(log_text.contains(mark), "missing {mark} in the log");
    }
    for veth_end in [VETH_NAT, VETH_CLI, VETH_OUTSIDE, VETH_MIDDLE] {
        let _ = Command::new("ip").args(["link", "del", veth_end]).output();
    }
    println!("PROOF NAT PUNCH DONE");
}

fn spawn_side(role: &str, dir: &std::path::Path, nonce: u16) -> std::process::Child {
    let _ = std::fs::create_dir_all(dir);
    let pid_file = dir.join("pid");
    let _ = std::fs::remove_file(&pid_file);
    let exe = std::env::current_exe().expect("current_exe");
    let script = format!(
        "echo $$ > {pid}; exec {exe} --nocapture --test-threads=1 udp_punch_through_stateful_nat",
        pid = pid_file.display(),
        exe = exe.display()
    );
    Command::new("unshare")
        .args(["--net", "--fork", "bash", "-c", &script])
        .env("NAT_ROLE", role)
        .env("NAT_PID", dir.display().to_string())
        .env("NAT_NONCE", nonce.to_string())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn side")
}

fn wait_for_pid(file: &std::path::Path) -> u32 {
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
