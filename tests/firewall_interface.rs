//! The firewall of the virtual interface against the real kernel, with IPv4 and IPv6. A thread
//! with its own network plays the member, and a pair of virtual cables plays the VPN.

use rustmin_vpn::firewall::{
    ufw_lets_in, Firewall, FirewallMode, FirewallRules, PortProtocol, PortRule, MAX_PORT_RULES,
};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

const INTERFACE: &str = "rustmin0";
const HOST: [&str; 2] = ["26.0.0.1", "fdfd::1a00:1"];
const MEMBER: [&str; 2] = ["26.0.0.2", "fdfd::1a00:2"];
const OTHER: &str = "10.77.0.1";
const WAIT: Duration = Duration::from_millis(400);

/// One test at a time. A program that another test starts holds a copy of every open file for a
/// moment, so an interface or a table would outlive its owner. The service starts no programs.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn run(command: &str) -> bool {
    let done = Command::new("sh").args(["-c", command]).output().unwrap();
    if !done.status.success() {
        eprintln!("{command}: {}", String::from_utf8_lossy(&done.stderr));
    }
    done.status.success()
}

/// Work for a thread that has its own network.
struct Place(mpsc::Sender<Box<dyn FnOnce() + Send>>, i32);

impl Place {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
        let (told, ready) = mpsc::channel();
        std::thread::spawn(move || {
            // SAFETY: plain calls. The new network belongs to this thread only.
            let id = unsafe {
                assert_eq!(libc::unshare(libc::CLONE_NEWNET), 0);
                libc::gettid()
            };
            told.send(id).unwrap();
            for work in rx {
                work();
            }
        });
        Self(tx, ready.recv().unwrap())
    }

    fn run<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = mpsc::channel();
        let send = move || tx.send(work()).unwrap();
        self.0.send(Box::new(send)).unwrap();
        rx.recv().unwrap()
    }
}

fn address(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse::<IpAddr>().unwrap(), port)
}

/// Whether somebody at the address accepts a connection and answers.
fn tcp_reaches(to: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&to, WAIT) else {
        return false;
    };
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let mut answer = [0; 2];
    stream.read_exact(&mut answer).is_ok() && &answer == b"ok"
}

fn udp_reaches(from: SocketAddr, to: SocketAddr) -> bool {
    let socket = UdpSocket::bind(from).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.send_to(b"?", to).unwrap();
    socket.recv_from(&mut [0; 2]).is_ok()
}

/// A program that answers on the port, for TCP and UDP.
fn serve(ip: &str, port: u16) {
    let tcp = TcpListener::bind(address(ip, port)).unwrap();
    let udp = UdpSocket::bind(address(ip, port)).unwrap();
    std::thread::spawn(move || {
        for stream in tcp.incoming() {
            let _ = stream.unwrap().write_all(b"ok");
        }
    });
    std::thread::spawn(move || loop {
        if let Ok((_, from)) = udp.recv_from(&mut [0; 8]) {
            let _ = udp.send_to(b"ok", from);
        }
    });
}

fn custom(ports: &[(PortProtocol, u16, u16)]) -> FirewallRules {
    FirewallRules {
        mode: FirewallMode::Custom,
        ports: ports
            .iter()
            .map(|&(protocol, first, last)| PortRule {
                protocol,
                first,
                last,
            })
            .collect(),
    }
}

#[test]
fn members_reach_only_what_the_chosen_mode_allows() {
    let _alone = ALONE.blocking_lock();
    // Only in a network of its own: the test makes interfaces.
    if std::fs::read_to_string("/proc/net/dev").is_ok_and(|text| !text.contains("test0")) {
        eprintln!("SKIPPED: needs its own network (scripts/test-network.sh)");
        return;
    }
    let member = Place::new();
    let container = Place::new();
    assert!(run(&format!(
        "ip link add {INTERFACE} type veth peer name peer0 && ip link set peer0 netns {} &&
         ip addr add {}/8 dev {INTERFACE} && ip addr add {}/64 dev {INTERFACE} nodad &&
         ip link set {INTERFACE} up &&
         ip link add inner0 type veth peer name inner1 && ip link set inner1 netns {} &&
         ip addr add {OTHER}/24 dev inner0 && ip link set inner0 up",
        member.1, HOST[0], HOST[1], container.1
    )));
    assert!(member.run(|| run(&format!(
        "ip link set lo up && ip addr add {}/8 dev peer0 && ip addr add {}/64 dev peer0 nodad &&
         ip link set peer0 up",
        MEMBER[0], MEMBER[1]
    ))));
    assert!(container.run(|| run(
        "ip link set lo up && ip addr add 10.77.0.2/24 dev inner1 && ip link set inner1 up &&
         ip route add default via 10.77.0.1"
    )));
    std::thread::sleep(Duration::from_millis(500));
    for ip in HOST {
        serve(ip, 4000);
        serve(ip, 4010);
    }
    member.run(|| MEMBER.map(|ip| serve(ip, 5000)));
    container.run(|| serve("10.77.0.2", 80));
    // A published port, as programs for containers make it, and one that goes to another port.
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    assert!(run(&format!(
        "nft 'table ip other {{ chain p {{ type nat hook prerouting priority dstnat;
           tcp dport 8080 dnat to 10.77.0.2:80; iifname {INTERFACE} tcp dport 4020 redirect to :4000; }}
           chain i {{ type filter hook input priority 0; tcp dport 9 drop; }}
         }}'"
    )));

    // What a member reaches: TCP and UDP of the port, for each address of this computer.
    let reached = |port: u16| {
        member.run(move || {
            HOST.map(|ip| {
                let to = address(ip, port);
                let from = if to.is_ipv4() { MEMBER[0] } else { MEMBER[1] };
                (tcp_reaches(to), udp_reaches(address(from, 0), to))
            })
        })
    };
    let published = |port| member.run(move || tcp_reaches(address(HOST[0], port)));
    const ALL: [(bool, bool); 2] = [(true, true); 2];
    const NONE: [(bool, bool); 2] = [(false, false); 2];
    let network_works = || {
        for (own, other) in HOST.into_iter().zip(MEMBER) {
            assert!(tcp_reaches(address(other, 5000)), "{other}");
            assert!(udp_reaches(address(own, 0), address(other, 5000)));
            let ping = format!("ping -c1 -W1 -s 3000 {own} >/dev/null");
            assert!(member.run(move || run(&ping)), "{own}");
        }
        assert!(member.run(|| run("ip neigh flush all")));
        assert!(run("ip neigh flush all"));
    };

    assert_eq!(reached(4000), ALL, "the test network works");
    assert!(published(8080) && published(4020));

    let protected = FirewallRules::only(FirewallMode::Protected);
    let mut firewall = Firewall::new(INTERFACE, &protected).unwrap().unwrap();
    assert_eq!(reached(4000), NONE);
    assert!(!published(8080), "a container is reached through the host");
    assert!(!published(4020));
    network_works();
    assert!(tcp_reaches(address("10.77.0.2", 80)), "other interfaces");
    assert!(container.run(|| tcp_reaches(address(HOST[0], 4000))));

    // A question to everyone gets its answers, and only there and only for a short time.
    for to in ["26.255.255.255", "224.0.2.60"] {
        let socket = UdpSocket::bind(address(HOST[0], 0)).unwrap();
        socket.set_broadcast(true).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        let own = socket.local_addr().unwrap();
        let answer = move || {
            let from = UdpSocket::bind(address(MEMBER[0], 0)).unwrap();
            from.send_to(b"!", own).unwrap();
        };
        member.run(answer);
        assert!(socket.recv_from(&mut [0; 2]).is_err(), "nobody asked");
        assert!(run(&format!(
            "ip route replace 224.0.0.0/4 dev {INTERFACE}"
        )));
        socket.send_to(b"?", address(to, 6000)).unwrap();
        member.run(answer);
        assert!(socket.recv_from(&mut [0; 2]).is_ok(), "{to}");
        std::thread::sleep(Duration::from_millis(4000));
        member.run(answer);
        assert!(socket.recv_from(&mut [0; 2]).is_err(), "too late");
    }

    // A service of the system that speaks to everyone by itself does not become reachable.
    let service = UdpSocket::bind(address(HOST[0], 5353)).unwrap();
    service.set_read_timeout(Some(WAIT)).unwrap();
    service
        .send_to(b"here", address("224.0.0.251", 5353))
        .unwrap();
    member.run(|| {
        let from = UdpSocket::bind(address(MEMBER[0], 5353)).unwrap();
        from.send_to(b"?", address(HOST[0], 5353)).unwrap();
    });
    assert!(service.recv_from(&mut [0; 2]).is_err(), "mDNS is reachable");

    // Another program that empties the rules of the system does not open this computer.
    assert!(run("nft list table inet rustmin0 >/dev/null"));
    assert!(!run("nft delete table inet rustmin0"));
    assert!(run("nft flush ruleset"));
    assert_eq!(reached(4000), NONE);
    assert!(!run("nft list table ip other"), "the flush did its work");

    // Only the ports of the list, with their protocol.
    use PortProtocol::{Tcp, Udp};
    firewall.replace(&custom(&[(Tcp, 4000, 4000)])).unwrap();
    assert_eq!(reached(4000), [(true, false); 2]);
    assert_eq!(reached(4010), NONE);
    firewall.replace(&custom(&[(Udp, 4005, 4010)])).unwrap();
    assert_eq!(reached(4000), NONE);
    assert_eq!(reached(4010), [(false, true); 2]);
    network_works();

    // The longest list fits, and a refused change leaves the rules before it.
    let mut longest = custom(&vec![(Tcp, 1, 2); MAX_PORT_RULES - 1]);
    longest.ports.extend(custom(&[(Tcp, 4010, 4010)]).ports);
    firewall.replace(&longest).unwrap();
    longest.ports.extend(custom(&[(Tcp, 4000, 4000)]).ports);
    assert!(firewall.replace(&longest).is_err());
    assert_eq!(reached(4010), [(true, false); 2]);
    assert_eq!(reached(4000), NONE);

    // The firewall of the system still decides: an open port here opens nothing there.
    assert!(run(
        "nft 'table ip other { chain i { type filter hook input priority 0; tcp dport 4010 drop; }
         }'"
    ));
    assert_eq!(reached(4010), [(false, false), (true, false)]);
    assert!(run("nft delete table ip other"));

    // Two programs for one interface: the second one does not take the rules away.
    assert!(Firewall::new(INTERFACE, &protected).is_err());
    assert_eq!(reached(4000), NONE);

    // The rules end with their owner, and can start again at once.
    for _ in 0..5 {
        drop(firewall);
        assert!(!run("nft list table inet rustmin0 2>/dev/null"));
        firewall = Firewall::new(INTERFACE, &protected).unwrap().unwrap();
    }
    assert_eq!(reached(4000), NONE);
    firewall
        .replace(&FirewallRules::only(FirewallMode::Unrestricted))
        .unwrap();
    assert_eq!(reached(4000), ALL);
    firewall = {
        drop(firewall);
        Firewall::new(INTERFACE, &protected).unwrap().unwrap()
    };
    assert_eq!(reached(4000), NONE);
    drop(firewall);
    assert_eq!(reached(4000), ALL);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_opens_the_interface_only_with_its_firewall() {
    use rustmin_vpn::client::control_flow::save_identity;
    use rustmin_vpn::client::identity::DeviceIdentity;
    use rustmin_vpn::daemon::ipc::{IpcCommand, IpcHandler, IpcResponse};
    use rustmin_vpn::daemon::Daemon;

    const NAME: &str = "rustmin9";
    let _alone = ALONE.lock().await;
    if std::fs::read_to_string("/proc/net/dev").is_ok_and(|text| !text.contains("test0")) {
        eprintln!("SKIPPED: needs its own network (scripts/test-network.sh)");
        return;
    }
    let dir = std::env::temp_dir().join(format!("rustmin-firewall-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let identity = DeviceIdentity {
        rid: 5_000_009,
        vip: [26, 9, 9, 9],
        server: [127, 0, 0, 1],
        name: "node".to_string(),
        companion: [1; 16],
        credential: vec![7; 32],
        legacy_credential: None,
    };
    save_identity(&dir, &identity).unwrap();
    let mut config = rustmin_vpn::config::Config::default();
    config.interface.interface_name = NAME.to_string();
    let mut daemon =
        Daemon::with_state_dir(config, dir.clone()).with_ipc_socket(dir.join("daemon.sock"));
    daemon.start().await.unwrap();
    let ctx = daemon.context();
    let send = async |command| match ctx.handle(command).await {
        IpcResponse::Success { .. } => Ok(()),
        IpcResponse::Error { code, message } => Err((code, message)),
        other => panic!("{other:?}"),
    };
    let power = |enable| IpcCommand::SwitchPower { enable };
    let choose = |rules| IpcCommand::SetFirewall { rules };
    let table = || {
        let listed = Command::new("nft")
            .args(["list", "table", "inet", NAME])
            .output()
            .unwrap();
        String::from_utf8(listed.stdout).unwrap()
    };
    let interface = || run(&format!("ip link show {NAME} 2>/dev/null"));

    // An installation from before the firewall works as before, until the user chooses.
    send(power(true)).await.unwrap();
    assert!(interface() && table().is_empty());
    let protected = FirewallRules::only(FirewallMode::Protected);
    send(choose(protected.clone())).await.unwrap();
    assert!(table().contains("drop"));
    send(choose(custom(&[(PortProtocol::Udp, 27015, 27030)])))
        .await
        .unwrap();
    assert!(table().contains("27015"), "{}", table());
    assert_eq!(
        send(choose(custom(&[(PortProtocol::Udp, 9, 1)])))
            .await
            .unwrap_err()
            .0,
        400
    );
    assert!(table().contains("27015"));
    for _ in 0..3 {
        send(power(false)).await.unwrap();
        assert!(!interface() && table().is_empty());
        send(power(true)).await.unwrap();
        assert!(interface() && table().contains("27015"));
    }
    send(choose(FirewallRules::only(FirewallMode::Unrestricted)))
        .await
        .unwrap();
    assert!(interface() && table().is_empty());

    // Without its firewall the interface stays closed.
    send(choose(protected)).await.unwrap();
    send(power(false)).await.unwrap();
    assert!(run(&format!("nft add table inet {NAME}")));
    assert_eq!(send(power(true)).await.unwrap_err().0, 501);
    assert!(!interface());
    assert!(run(&format!("nft delete table inet {NAME}")));
    send(power(true)).await.unwrap();
    assert!(interface() && table().contains("drop"));
    daemon.stop().await.unwrap();
    assert!(table().is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_rule_that_ufw_needs_for_the_interface_is_found() {
    let _alone = ALONE.blocking_lock();
    // SAFETY: a plain call. The new network belongs to this thread only.
    if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
        eprintln!("SKIPPED: needs its own network (scripts/test-network.sh)");
        return;
    }
    assert_eq!(ufw_lets_in(INTERFACE), None, "no UFW in nftables");
    assert!(run(
        "nft 'table ip filter { chain ufw-user-input { tcp dport 25565 accept; }; }'"
    ));
    assert_eq!(ufw_lets_in(INTERFACE), Some(false));
    // More rules than one answer of the kernel holds.
    let many: String = (1..=600)
        .map(|port| format!("add rule ip filter ufw-user-input udp dport {port} accept\n"))
        .collect();
    let file = std::env::temp_dir().join(format!("rustmin-ufw-{}", std::process::id()));
    std::fs::write(&file, many).unwrap();
    assert!(run(&format!("nft -f {}", file.display())));
    std::fs::remove_file(&file).unwrap();
    assert_eq!(ufw_lets_in(INTERFACE), Some(false));
    let add = "nft add rule ip filter ufw-user-input iifname";
    assert!(run(&format!("{add} eth0 accept")));
    assert_eq!(ufw_lets_in(INTERFACE), Some(false));
    assert!(run(&format!("{add} {INTERFACE} counter accept")));
    assert_eq!(ufw_lets_in(INTERFACE), Some(true));
}
