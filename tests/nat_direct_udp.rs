use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::transport::PeerTransport;
use std::process::{Command, Stdio};
use std::time::Duration;

const INITIATOR_FRAME: &[u8] = b"FRAME-DIALER-0123456789";
const ACCEPTOR_FRAME: &[u8] = b"FRAME-ACCEPTOR-9876543210";
const DEADLINE: Duration = Duration::from_secs(25);
const IP_ACCEPTOR: &str = "10.99.5.2";
const IP_INITIATOR: &str = "10.99.5.1";
const ACCEPTOR_PORT: u16 = 45000;
const VETH_ACCEPTOR: &str = "vethu2";
const VETH_INITIATOR: &str = "vethu1";

#[test]
fn direct_udp_between_two_subnets_over_veth() {
    if std::env::var("DIRECT_UDP_ROLE").is_ok() {
        if !has_privilege() {
            println!("DIRECT_UDP SKIPPED: without CAP_NET_ADMIN");
            return;
        }
        child();
        return;
    }
    if !has_privilege() {
        eprintln!("DIRECT_UDP SKIPPED: without CAP_NET_ADMIN");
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
    let role = std::env::var("DIRECT_UDP_ROLE").expect("role");
    let own_ip = std::env::var("DIRECT_UDP_OWN_IP").expect("own ip");
    let veth = std::env::var("DIRECT_UDP_VETH").expect("veth");
    let nonce: u16 = std::env::var("DIRECT_UDP_NONCE")
        .expect("nonce")
        .parse()
        .expect("invalid nonce");
    let pid_file = std::env::var("DIRECT_UDP_PID").expect("pid file");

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
            vec!["addr", "add", &format!("{own_ip}/24"), "dev", &veth],
        ] {
            let _ = Command::new("ip").args(&args).output();
        }
        let tcpdump_log = format!("{}/tcpdump_{role}.log", proof_dir().display());
        let capture = Command::new("tcpdump")
            .args([
                "-i",
                "any",
                "--immediate-mode",
                "-U",
                "-c",
                "200",
                "-w",
                &format!("{}/capture_{role}.pcap", proof_dir().display()),
            ])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&tcpdump_log).expect("log of tcpdump"))
            .spawn();
        tokio::time::sleep(Duration::from_millis(400)).await;

        let link_state = Command::new("ip")
            .args(["-s", "link", "show", veth.as_ref()])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let routes = Command::new("ip")
            .args(["route", "show"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let all = Command::new("ip")
            .args(["-o", "link", "show"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        println!(
            "LINK_BEFORE {role} veth={veth}\n{link_state}ROUTES {role}\n{routes}ALL {role}\n{all}"
        );
        let before = counter_set(&veth);

        if role == "acceptor" {
            let listen_socket: std::net::SocketAddr = format!("{IP_ACCEPTOR}:{ACCEPTOR_PORT}")
                .parse()
                .expect("acceptor address");
            let channel =
                tokio::time::timeout(DEADLINE, udp_direct_accept(listen_socket, 0, 0, 0, nonce))
                    .await
                    .expect("acceptor deadline")
                    .expect("udp_direct_accept failed");
            println!("ACCEPTOR_READY listen={listen_socket}");
            permute_frames(channel, ACCEPTOR_FRAME, INITIATOR_FRAME, &role).await;
        } else {
            let destination: std::net::SocketAddr = format!("{IP_ACCEPTOR}:{ACCEPTOR_PORT}")
                .parse()
                .expect("destination address");
            let channel =
                tokio::time::timeout(DEADLINE, udp_direct_connect(destination, 0, 0, 0, nonce))
                    .await
                    .expect("initiator deadline")
                    .expect("udp_direct_connect failed");
            println!("DIALER_READY destination={destination} source={own_ip}");
            permute_frames(channel, INITIATOR_FRAME, ACCEPTOR_FRAME, &role).await;
        }

        if let Ok(mut c) = capture {
            tokio::time::sleep(Duration::from_millis(600)).await;
            let _ = Command::new("kill")
                .args(["-TERM", &c.id().to_string()])
                .output();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = c.wait();
            if let Ok(txt) = std::fs::read_to_string(&tcpdump_log) {
                println!("TCPDUMP_LOG {role}: {txt}");
            }
        }
        let after = counter_set(&veth);
        println!("COUNTERS {role} veth={veth} before={before:?} after={after:?}");
        let _ = std::fs::write(format!("{pid_file}.end"), "ok");
    });
}

async fn permute_frames(mut channel: impl PeerTransport, my: &[u8], from_other: &[u8], role: &str) {
    channel.send(my.to_vec()).await.expect("send");
    let came = tokio::time::timeout(DEADLINE, channel.receive())
        .await
        .expect("delivery deadline")
        .expect("delivery failed");
    assert_eq!(
        came.payload, from_other,
        "{role}: the frame must come back byte for byte"
    );
    println!(
        "FRAME_OK role={role} bytes={} content={:?}",
        came.payload.len(),
        String::from_utf8_lossy(&came.payload)
    );
}

fn counter_set(veth: &str) -> (u64, u64) {
    let outbound = Command::new("ip")
        .args(["-s", "link", "show", veth])
        .output()
        .expect("counters of the veth");
    let txt = String::from_utf8_lossy(&outbound.stdout).to_string();
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in txt.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 3 && fields.iter().all(|c| c.chars().all(|d| d.is_ascii_digit())) {
            if rx == 0 {
                rx = fields[1].parse().unwrap_or(0);
            } else if tx == 0 {
                tx = fields[1].parse().unwrap_or(0);
            }
        }
    }
    (rx, tx)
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

fn proof_dir() -> std::path::PathBuf {
    std::path::PathBuf::from("target/test-output/direct_udp")
}

fn parent() {
    let exe = std::env::current_exe().expect("current_exe");
    let dir = proof_dir();
    let _ = std::fs::create_dir_all(&dir);
    let nonce = random_nonce().expect("proof nonce");

    for veth_end in [VETH_INITIATOR, VETH_ACCEPTOR] {
        let _ = Command::new("ip").args(["link", "del", veth_end]).output();
    }
    let created = Command::new("ip")
        .args([
            "link",
            "add",
            VETH_INITIATOR,
            "type",
            "veth",
            "peer",
            "name",
            VETH_ACCEPTOR,
        ])
        .output()
        .expect("create veth");
    assert!(created.status.success(), "create the veth pair");

    let dir_a = dir.join("acceptor");
    let dir_b = dir.join("dialer");
    let _ = std::fs::create_dir_all(&dir_a);
    let _ = std::fs::create_dir_all(&dir_b);
    for file in ["pid", "end"] {
        let _ = std::fs::remove_file(dir_a.join(file));
        let _ = std::fs::remove_file(dir_b.join(file));
    }

    let is_acceptor = spawn_side(
        &exe,
        "acceptor",
        &dir_a,
        VETH_ACCEPTOR,
        IP_ACCEPTOR,
        IP_INITIATOR,
        nonce,
    );
    let initiator = spawn_side(
        &exe,
        "dialer",
        &dir_b,
        VETH_INITIATOR,
        IP_INITIATOR,
        IP_ACCEPTOR,
        nonce,
    );
    let pid_a = wait_for_pid(&dir_a.join("pid"));
    let pid_b = wait_for_pid(&dir_b.join("pid"));

    let moved = Command::new("ip")
        .args(["link", "set", VETH_ACCEPTOR, "netns", &pid_a.to_string()])
        .output()
        .expect("move the acceptor veth");
    assert!(moved.status.success(), "move the acceptor end");
    let moved2 = Command::new("ip")
        .args(["link", "set", VETH_INITIATOR, "netns", &pid_b.to_string()])
        .output()
        .expect("move the initiator veth");
    assert!(moved2.status.success(), "move the initiator end");

    let mut log_text = String::new();
    for (name, child) in [("acceptor", is_acceptor), ("dialer", initiator)] {
        let outbound = child.wait_with_output().expect("wait");
        let text = String::from_utf8_lossy(&outbound.stdout).to_string();
        println!(
            "--- child {name} status={:?} ---\n{text}",
            outbound.status.code()
        );
        assert!(
            outbound.status.success(),
            "child {name} failed: {:?}\n{text}",
            outbound.status.code()
        );
        log_text.push_str(&text);
    }

    for mark in ["ACCEPTOR_READY", "DIALER_READY"] {
        assert!(log_text.contains(mark), "missing {mark} in the log");
    }
    assert_eq!(
        log_text.matches("FRAME_OK").count(),
        2,
        "both sides must return the frame"
    );

    for veth_end in [VETH_INITIATOR, VETH_ACCEPTOR] {
        let _ = Command::new("ip").args(["link", "del", veth_end]).output();
    }
    for name in ["acceptor", "dialer"] {
        let required = name == "acceptor";
        let file = dir.join(format!("capture_{name}.pcap"));
        let frames = Command::new("tshark")
            .args([
                "-r",
                file.to_str().expect("path"),
                "-Y",
                "udp.port == 45000",
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "ip.src",
                "-e",
                "udp.srcport",
                "-e",
                "ip.dst",
                "-e",
                "udp.dstport",
                "-e",
                "udp.length",
            ])
            .output();
        match frames {
            Ok(o) if o.status.success() => {
                let text = String::from_utf8_lossy(&o.stdout).to_string();
                let lines = text.lines().filter(|l| !l.trim().is_empty()).count();
                println!("--- capture {name}: {lines} UDP datagrams on 45000 ---\n{text}");
                if required {
                    assert!(
                        lines >= 4,
                        "the acceptor capture must show punch and ENET frames"
                    );
                }
            }
            _ => println!("capture {name}: no readable summary"),
        }
    }
    println!("PROOF UDP BETWEEN SUBNETS DONE nonce={nonce:#06x}");
}

fn spawn_side(
    exe: &std::path::Path,
    role: &str,
    dir: &std::path::Path,
    veth: &str,
    own_ip: &str,
    remote_ip: &str,
    nonce: u16,
) -> std::process::Child {
    let pid_file = dir.join("pid");
    let script = format!(
        "echo $$ > {pid}; exec {exe} --nocapture --test-threads=1 direct_udp_between_two_subnets_over_veth",
        pid = pid_file.display(),
        exe = exe.display()
    );
    Command::new("unshare")
        .args(["--net", "--fork", "bash", "-c", &script])
        .env("DIRECT_UDP_ROLE", role)
        .env("DIRECT_UDP_OWN_IP", own_ip)
        .env("DIRECT_UDP_REMOTE_IP", remote_ip)
        .env("DIRECT_UDP_VETH", veth)
        .env("DIRECT_UDP_NONCE", nonce.to_string())
        .env("DIRECT_UDP_PID", dir.display().to_string())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn side")
}

fn wait_for_pid(file: &std::path::Path) -> u32 {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < deadline {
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
