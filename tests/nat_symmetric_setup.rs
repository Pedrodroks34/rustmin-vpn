use anyhow::Result;
use std::io::Write;
use std::net::UdpSocket;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const DIR: &str = "target/test-output/symmetric_nat";

const ECHO_PORT: u16 = 45100;
const PORT_B: u16 = 34002;
const PORT_A: u16 = 34001;

const IP_CLI_A: &str = "10.31.1.2";
const IP_NAT_A_INT: &str = "10.31.1.1";
const IP_EXT_A: &str = "198.51.100.1";
const IP_EXT_MIDDLE_A: &str = "198.51.100.2";

const IP_CLI_B: &str = "10.31.2.2";
const IP_NAT_B_INT: &str = "10.31.2.1";
const IP_EXT_B: &str = "192.0.2.1";
const IP_EXT_MIDDLE_B: &str = "192.0.2.2";

const L_CLI_A: &str = "fca";
const L_NAT_A_INT: &str = "fna";
const L_NAT_A_EXT: &str = "fae";
const L_MIDDLE_A: &str = "fma";
const L_MIDDLE_B: &str = "fmb";
const L_NAT_B_EXT: &str = "fbe";
const L_NAT_B_INT: &str = "fbi";
const L_CLI_B: &str = "fcb";

struct Layout {
    case: String,
    dir: std::path::PathBuf,
    control: String,
}

impl Layout {
    fn new_with_control(case: &str, control: &str) -> Self {
        let dir = std::path::PathBuf::from(format!("{DIR}/{case}"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        Self {
            case: case.to_string(),
            dir,
            control: control.to_string(),
        }
    }

    fn open(case: &str) -> Self {
        let dir = std::path::PathBuf::from(format!("{DIR}/{case}"));
        let _ = std::fs::create_dir_all(&dir);
        Self {
            case: case.to_string(),
            dir,
            control: std::env::var("SYMMETRIC_NAT_CONTROL").unwrap_or_default(),
        }
    }

    fn sfx(&self) -> String {
        if let Ok(v) = std::env::var("SYMMETRIC_NAT_SUFFIX") {
            if !v.is_empty() {
                return v;
            }
        }
        let mut h: u32 = 2166136261;
        for b in self.case.as_bytes() {
            h ^= *b as u32;
            h = h.wrapping_mul(16777619);
        }
        format!("{:04x}", h % 0x10000)
    }

    fn lk(&self, base: &str) -> String {
        format!("{base}{}", self.sfx())
    }

    fn file(&self, name: &str) -> std::path::PathBuf {
        self.dir.join(name)
    }

    fn clear(&self) {
        let _ = std::fs::remove_file(self.file("end"));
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
            let outbound = Command::new("ip").args(["-o", "link", "show"]).output();
            let Ok(outbound) = outbound else { continue };
            let text = String::from_utf8_lossy(&outbound.stdout).to_string();
            for line in text.lines() {
                let Some(name) = line.split(':').next() else {
                    continue;
                };
                let Some(after) = name.split_whitespace().nth(1) else {
                    continue;
                };
                let name = after.split('@').next().unwrap_or(after);
                if name.starts_with(base) {
                    let _ = Command::new("ip").args(["link", "del", name]).output();
                }
            }
        }
    }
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
    let out = Command::new("ip").args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        anyhow::bail!(
            "ip {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        )
    }
}

fn outbound(args: &[&str]) -> String {
    Command::new(args[0])
        .args(&args[1..])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

fn has_privilege() -> bool {
    // Tests run in parallel, so the probe interface is created once per process.
    static CREATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CREATED.get_or_init(|| {
        let probe = format!("probe{:x}", std::process::id());
        let ip = |args: &[&str]| {
            Command::new("ip")
                .args(args)
                .output()
                .is_ok_and(|o| o.status.success())
        };
        ip(&["link", "add", &probe, "type", "dummy"]) && ip(&["link", "del", &probe])
    })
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

fn wait_for_file(path: &std::path::Path, deadline: Duration) -> Result<String> {
    let signal = path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().contains("ready"));
    let finish = Instant::now() + deadline;
    while Instant::now() < finish {
        match std::fs::read_to_string(path) {
            // The writer creates the file before it fills it. Only the signals `ready` are empty on purpose.
            Ok(t) if t.trim().is_empty() && !signal => {}
            Ok(t) => return Ok(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => anyhow::bail!("{}: {e}", path.display()),
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    anyhow::bail!("{} did not appear within {deadline:?}", path.display());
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
            "-p".into(),
            "udp".into(),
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
            "-p".into(),
            "udp".into(),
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

fn apply_rules(rules: &[Vec<String>]) -> Result<()> {
    for rule in rules {
        let args = args_iptables(rule, "-A");
        run(&args)?;
    }
    Ok(())
}

fn wait_for_observations(
    layout: &Layout,
    ip: &str,
    deadline: Duration,
) -> Option<std::net::SocketAddr> {
    let finish = Instant::now() + deadline;
    while Instant::now() < finish {
        for line in observations(layout) {
            if let Some(o) = origin_of(&line) {
                if o.ip().to_string() == ip {
                    return Some(o);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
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

fn role_middle(layout: &Layout) -> Result<()> {
    let middle_a = layout.lk(L_MIDDLE_A);
    let middle_b = layout.lk(L_MIDDLE_B);
    wait_for_link(&middle_a, Duration::from_secs(30))?;
    wait_for_link(&middle_b, Duration::from_secs(30))?;
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "set", &middle_a, "up"],
        vec![
            "addr",
            "add",
            &format!("{IP_EXT_MIDDLE_A}/24"),
            "dev",
            &middle_a,
        ],
        vec!["link", "set", &middle_b, "up"],
        vec![
            "addr",
            "add",
            &format!("{IP_EXT_MIDDLE_B}/24"),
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
        let _ = Command::new("iptables").args(&args).output();
    }
    let _ = Command::new("iptables")
        .args(["-P", "FORWARD", "DROP"])
        .output();

    let observed = layout.file("middle_obs.txt");
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&observed)?;
    eprintln!(
        "MIDDLE_ADDRS {}",
        outbound(&["ip", "-o", "addr", "show"]).replace('\n', " | ")
    );
    eprintln!(
        "MIDDLE_LINKS {}",
        outbound(&["ip", "-o", "link", "show"]).replace('\n', " | ")
    );
    let mut socks = Vec::new();
    for ip in [IP_EXT_MIDDLE_A, IP_EXT_MIDDLE_B] {
        let s = UdpSocket::bind(format!("{ip}:{ECHO_PORT}"))?;
        s.set_read_timeout(Some(Duration::from_millis(200)))?;
        socks.push(s);
    }
    std::fs::write(layout.file("ready_middle"), "")?;
    let finish = layout.file("end");
    let mut buf = [0u8; 2048];
    loop {
        if finish.exists() {
            return Ok(());
        }
        for s in &socks {
            if let Ok((n, from)) = s.recv_from(&mut buf) {
                let load = String::from_utf8_lossy(&buf[..n]).to_string();
                writeln!(log, "obs {from} {load}")?;
                log.flush()?;
                if !load.starts_with("ECHO:") {
                    let mut response = b"ECHO:".to_vec();
                    response.extend_from_slice(&buf[..n]);
                    let _ = s.send_to(&response, from);
                }
            }
        }
    }
}

fn role_cli_b(layout: &Layout) -> Result<()> {
    let cli = layout.lk(L_CLI_B);
    wait_for_link(&cli, Duration::from_secs(30))?;
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "set", &cli, "up"],
        vec!["addr", "add", &format!("{IP_CLI_B}/24"), "dev", &cli],
        vec!["route", "add", "default", "via", IP_NAT_B_INT],
    ] {
        run_ip(&args)?;
    }
    disable_rp_filter(&[&cli, "lo"]);
    wait_for_file(&layout.file("ready_middle"), Duration::from_secs(90))?;
    wait_for_file(&layout.file("ready_nat_b"), Duration::from_secs(90))?;
    let sock = UdpSocket::bind(format!("0.0.0.0:{PORT_B}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(200)))?;
    std::fs::write(layout.file("ready_cli_b"), "")?;
    let observed = layout.file("cli_b_obs.txt");
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&observed)?;
    let finish = layout.file("end");
    let mut buf = [0u8; 2048];
    loop {
        if finish.exists() {
            return Ok(());
        }
        for (load, destination) in [
            (
                b"PROBE-A".as_slice(),
                format!("{IP_EXT_MIDDLE_A}:{ECHO_PORT}"),
            ),
            (
                b"PROBE-B".as_slice(),
                format!("{IP_EXT_MIDDLE_B}:{ECHO_PORT}"),
            ),
            (
                b"PROBE-C".as_slice(),
                format!("{IP_EXT_MIDDLE_A}:{ECHO_PORT}"),
            ),
        ] {
            let _ = sock.send_to(load, destination);
        }
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let load = String::from_utf8_lossy(&buf[..n]).to_string();
            writeln!(log, "recv {from} {load}")?;
            log.flush()?;
            if !load.starts_with("ECHO:") {
                let _ = sock.send_to(&buf[..n], from);
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn role_cli_a(layout: &Layout) -> Result<()> {
    let cli = layout.lk(L_CLI_A);
    wait_for_link(&cli, Duration::from_secs(30))?;
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["link", "set", &cli, "up"],
        vec!["addr", "add", &format!("{IP_CLI_A}/24"), "dev", &cli],
        vec!["route", "add", "default", "via", IP_NAT_A_INT],
    ] {
        run_ip(&args)?;
    }
    disable_rp_filter(&[&cli, "lo"]);
    wait_for_file(&layout.file("ready_middle"), Duration::from_secs(90))?;
    wait_for_file(&layout.file("ready_nat_a"), Duration::from_secs(90))?;
    std::fs::write(layout.file("ready_cli_a"), "")?;
    let target = wait_for_file(&layout.file("target"), Duration::from_secs(90))?;
    let destination: std::net::SocketAddr = target.trim().parse()?;
    let sock = UdpSocket::bind(format!("0.0.0.0:{PORT_A}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut buf = [0u8; 2048];
    let mut result = "result ok=false bytes=0".to_string();
    let finish = Instant::now() + Duration::from_secs(25);
    while Instant::now() < finish {
        let _ = sock.send_to(b"PUNCH-PAYLOAD", destination);
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            result = format!(
                "result ok=true bytes={n} from={from} text={}",
                String::from_utf8_lossy(&buf[..n])
            );
            break;
        }
    }
    std::fs::write(layout.file("result_cli_a"), result)?;
    Ok(())
}

fn role_nat(layout: &Layout, side: char) -> Result<()> {
    let (int, ext, ext_ip, priv_cli, neighbor) = if side == 'a' {
        (
            layout.lk(L_NAT_A_INT),
            layout.lk(L_NAT_A_EXT),
            IP_EXT_A,
            IP_CLI_A,
            IP_EXT_MIDDLE_A,
        )
    } else {
        (
            layout.lk(L_NAT_B_INT),
            layout.lk(L_NAT_B_EXT),
            IP_EXT_B,
            IP_CLI_B,
            IP_EXT_MIDDLE_B,
        )
    };
    wait_for_link(&int, Duration::from_secs(30)).map_err(|e| anyhow::anyhow!("link int: {e}"))?;
    wait_for_link(&ext, Duration::from_secs(30)).map_err(|e| anyhow::anyhow!("link ext: {e}"))?;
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
        vec!["route", "add", "default", "via", neighbor],
    ] {
        run_ip(&args).map_err(|e| anyhow::anyhow!("config: {e}"))?;
    }
    disable_rp_filter(&[&int, &ext, "lo"]);
    let _ = Command::new("sysctl")
        .args(["-w", "net.ipv4.ip_forward=1"])
        .output();
    let control = std::env::var("SYMMETRIC_NAT_CONTROL").unwrap_or_default();
    let rules: Vec<Vec<String>> = nat_rules(&int, &ext, ext_ip, priv_cli)
        .into_iter()
        .filter(|r| {
            let text = r.join(" ");
            !(control == "without_snat" && text.contains("SNAT"))
                && !(control == "without_dnat" && text.contains("DNAT"))
        })
        .collect();
    println!(
        "NAT_{} CONTROL={control} RULES={}",
        side.to_ascii_uppercase(),
        rules.len()
    );
    apply_rules(&rules).map_err(|e| anyhow::anyhow!("rules: {e}"))?;
    let _ = Command::new("iptables")
        .args(["-P", "FORWARD", "DROP"])
        .output();
    std::fs::write(layout.file(&format!("ready_nat_{side}")), "")
        .map_err(|e| anyhow::anyhow!("ready: {e}"))?;
    let finish = layout.file("end");
    while !finish.exists() {
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn spawn_role(exe: &std::path::Path, layout: &Layout, role: &str) -> Result<Child> {
    let script = format!(
        "echo $$ > {}/pid_{}; exec {} --nocapture --exact role_process --test-threads=1",
        layout.dir.display(),
        role,
        exe.display()
    );
    let output_file = std::fs::File::create(layout.file(&format!("output_{role}")))?;
    let error_file = std::fs::File::create(layout.file(&format!("error_{role}")))?;
    Ok(Command::new("unshare")
        .args(["--net", "--fork", "bash", "-c", &script])
        .env("SYMMETRIC_NAT_ROLE", role)
        .env("SYMMETRIC_NAT_CASE", &layout.case)
        .env("SYMMETRIC_NAT_CONTROL", &layout.control)
        .env("SYMMETRIC_NAT_SUFFIX", layout.sfx())
        .stdout(Stdio::from(output_file))
        .stderr(Stdio::from(error_file))
        .spawn()?)
}

fn wait_for_pid(layout: &Layout, role: &str) -> Result<u32> {
    let text = wait_for_file(
        &layout.file(&format!("pid_{role}")),
        Duration::from_secs(30),
    )?;
    text.trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid pid of {role}: {e}"))
}

fn move_to(interface: &str, pid: u32) -> Result<()> {
    run(&["ip", "link", "set", interface, "netns", &pid.to_string()])
}

struct Topology {
    layout: Layout,
    children: Vec<Child>,
    pids: Vec<(String, u32)>,
}

impl Topology {
    fn build(case: &str) -> Result<Self> {
        Self::build_with_control(case, "")
    }

    fn build_with_control(case: &str, control: &str) -> Result<Self> {
        let layout = Layout::new_with_control(case, control);
        layout.clear();
        let exe = std::env::current_exe()?;
        let mut children = Vec::new();
        for role in ["middle", "nat_a", "nat_b", "cli_a", "cli_b"] {
            children.push(spawn_role(&exe, &layout, role)?);
        }
        let mut pids = Vec::new();
        for role in ["middle", "nat_a", "nat_b", "cli_a", "cli_b"] {
            pids.push((role, wait_for_pid(&layout, role)?));
        }
        let pid_of = |role: &str| -> u32 {
            pids.iter()
                .find(|(p, _)| *p == role)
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
            let veth_a = layout.lk(a);
            let nb = layout.lk(b);
            run(&[
                "ip", "link", "add", &veth_a, "type", "veth", "peer", "name", &nb,
            ])?;
            move_to(&veth_a, pid_of(pa))?;
            move_to(&nb, pid_of(pb))?;
        }
        let mut topology_links = String::new();
        for role in ["middle", "nat_a", "nat_b", "cli_a", "cli_b"] {
            let pid = pid_of(role);
            let links = outbound(&[
                "nsenter",
                "-t",
                &pid.to_string(),
                "-n",
                "ip",
                "-o",
                "link",
                "show",
            ]);
            topology_links.push_str(&format!("TOPOLOGY_LINKS {role}: {}\n", links));
        }
        let _ = std::fs::write(layout.file("topology_links.txt"), topology_links);
        for role in ["middle", "nat_a", "nat_b", "cli_a", "cli_b"] {
            wait_for_file(
                &layout.file(&format!("ready_{role}")),
                Duration::from_secs(40),
            )?;
        }
        Ok(Self {
            layout,
            children,
            pids: pids.iter().map(|(p, pid)| (p.to_string(), *pid)).collect(),
        })
    }

    fn pid(&self, role: &str) -> u32 {
        self.pids
            .iter()
            .find(|(p, _)| p == role)
            .map(|(_, pid)| *pid)
            .unwrap_or(0)
    }

    fn ns(&self, role: &str, args: &[&str]) -> String {
        let pid = self.pid(role);
        let pid_txt = pid.to_string();
        let mut complete: Vec<&str> = vec!["nsenter", "-t", &pid_txt, "-n"];
        complete.extend_from_slice(args);
        outbound(&complete)
    }

    fn ns_ok(&self, role: &str, args: &[&str]) -> bool {
        let pid = self.pid(role);
        Command::new("nsenter")
            .args(["-t", &pid.to_string(), "-n"])
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn ns_has_rule(&self, role: &str, rule: &[String]) -> bool {
        let args = args_iptables(rule, "-C");
        self.ns_ok(role, &args)
    }

    fn verify(&self) -> Result<()> {
        for role in ["middle", "nat_a", "nat_b", "cli_a", "cli_b"] {
            for line in self.ns(role, &["sysctl", "-a"]).lines() {
                if line.contains(".rp_filter") && !line.contains("= 0") {
                    anyhow::bail!("reverse path filtering is active on {role}: {line}");
                }
            }
        }
        let mut snapshot = String::new();
        for role in ["middle", "nat_a", "nat_b", "cli_a", "cli_b"] {
            snapshot.push_str(&format!("=== {role} iptables-save ===\n"));
            snapshot.push_str(&self.ns(role, &["iptables-save"]));
            snapshot.push_str(&format!("=== {role} ip addr ===\n"));
            snapshot.push_str(&self.ns(role, &["ip", "-o", "addr", "show"]));
            snapshot.push_str(&format!("=== {role} ip route ===\n"));
            snapshot.push_str(&self.ns(role, &["ip", "route", "show"]));
            snapshot.push_str(&format!("=== {role} rp_filter ===\n"));
            for line in self.ns(role, &["sysctl", "-a"]).lines() {
                if line.contains("rp_filter") {
                    snapshot.push_str(line);
                    snapshot.push('\n');
                }
            }
        }
        let _ = std::fs::write(self.layout.file("rules_snapshot.txt"), snapshot);
        for (side, role, int, ext, ext_ip, priv_cli) in [
            (
                'a',
                "nat_a",
                self.layout.lk(L_NAT_A_INT),
                self.layout.lk(L_NAT_A_EXT),
                IP_EXT_A,
                IP_CLI_A,
            ),
            (
                'b',
                "nat_b",
                self.layout.lk(L_NAT_B_INT),
                self.layout.lk(L_NAT_B_EXT),
                IP_EXT_B,
                IP_CLI_B,
            ),
        ] {
            for rule in nat_rules(&int, &ext, ext_ip, priv_cli) {
                let text = rule.join(" ");
                let omitted = (self.layout.control == "without_snat" && text.contains("SNAT"))
                    || (self.layout.control == "without_dnat" && text.contains("DNAT"));
                if omitted {
                    anyhow::ensure!(
                        !self.ns_has_rule(role, &rule),
                        "NAT {side} should not have the rule {text}"
                    );
                    continue;
                }
                anyhow::ensure!(
                    self.ns_has_rule(role, &rule),
                    "NAT {side} lacks the rule {text}"
                );
            }
            let addr = self.ns(role, &["ip", "-o", "addr", "show"]);
            anyhow::ensure!(
                addr.contains(ext_ip),
                "NAT {side} lacks the external address {ext_ip}"
            );
            let fwd = self.ns(role, &["sysctl", "-n", "net.ipv4.ip_forward"]);
            anyhow::ensure!(fwd.trim() == "1", "NAT {side} does not forward: {fwd}");
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        let _ = std::fs::write(self.layout.file("end"), "");
        std::thread::sleep(Duration::from_millis(300));
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.layout.clear();
    }
}

fn observations(layout: &Layout) -> Vec<String> {
    std::fs::read_to_string(layout.file("middle_obs.txt"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.to_string())
        .collect()
}

fn origin_of(line: &str) -> Option<std::net::SocketAddr> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "obs" {
        return None;
    }
    parts.next()?.parse().ok()
}

#[test]
fn role_process() {
    if let Ok(role) = std::env::var("SYMMETRIC_NAT_ROLE") {
        let case = std::env::var("SYMMETRIC_NAT_CASE").unwrap_or_default();
        let layout = Layout::open(&case);
        let r = match role.as_str() {
            "middle" => role_middle(&layout),
            "cli_b" => role_cli_b(&layout),
            "cli_a" => role_cli_a(&layout),
            "nat_a" => role_nat(&layout, 'a'),
            "nat_b" => role_nat(&layout, 'b'),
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
fn symmetric_setup_configures_and_verifies_before_traffic() -> Result<()> {
    if !has_privilege() {
        eprintln!("SYMMETRIC_NAT SKIPPED: without CAP_NET_ADMIN");
        return Ok(());
    }
    let mut top = Topology::build("setup").expect("build the topology");
    if let Err(e) = top.verify() {
        top.shutdown();
        panic!("the symmetric topology did not verify: {e}");
    }
    println!("SETUP_OK");
    top.shutdown();
    Ok(())
}

#[test]
fn nat_keeps_external_port_across_destinations() -> Result<()> {
    if !has_privilege() {
        eprintln!("SYMMETRIC_NAT SKIPPED: without CAP_NET_ADMIN");
        return Ok(());
    }
    let mut top = Topology::build("port").expect("build the topology");
    if let Err(e) = top.verify() {
        top.shutdown();
        panic!("the symmetric topology did not verify: {e}");
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut lines = Vec::new();
    while Instant::now() < deadline && lines.len() < 3 {
        lines = observations(&top.layout);
        if lines.len() < 3 {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let origins: Vec<std::net::SocketAddr> = lines.iter().filter_map(|l| origin_of(l)).collect();
    let ports: Vec<u16> = origins.iter().map(|o| o.port()).collect();
    println!("OBSERVED {origins:?}");
    let stable = origins.len() >= 3 && ports.windows(2).all(|w| w[0] == w[1]);
    println!("STABLE_EXTERNAL_PORT={stable}");
    top.shutdown();
    assert!(
        stable,
        "the external port should be the same for all three destinations: {ports:?}"
    );
    Ok(())
}

#[test]
fn nat_delivers_foreign_origin_packet_through_mapping() -> Result<()> {
    if !has_privilege() {
        eprintln!("SYMMETRIC_NAT SKIPPED: without CAP_NET_ADMIN");
        return Ok(());
    }
    let mut top = Topology::build("foreign").expect("build the topology");
    if let Err(e) = top.verify() {
        top.shutdown();
        panic!("the symmetric topology did not verify: {e}");
    }
    let mapped = wait_for_observations(&top.layout, IP_EXT_B, Duration::from_secs(20))
        .expect("NAT B did not translate client B outward");
    println!("MAPPED_ENDPOINT {mapped}");
    std::fs::write(top.layout.file("target"), mapped.to_string())?;
    let result = wait_for_file(&top.layout.file("result_cli_a"), Duration::from_secs(30))?;
    println!("RESULT {result}");
    let ok = result.contains("ok=true");
    let no_b = std::fs::read_to_string(top.layout.file("cli_b_obs.txt")).unwrap_or_default();
    println!("RECEIVED_BY_B {no_b:?}");
    top.shutdown();
    assert!(
        ok,
        "the packet from a foreign source did not reach the mapping"
    );
    assert!(
        no_b.contains("PUNCH-PAYLOAD"),
        "client B did not receive the packet from a foreign source"
    );
    Ok(())
}

#[test]
fn negative_control_without_snat_does_not_translate() -> Result<()> {
    if !has_privilege() {
        eprintln!("SYMMETRIC_NAT SKIPPED: without CAP_NET_ADMIN");
        return Ok(());
    }
    let mut top =
        Topology::build_with_control("without_snat", "without_snat").expect("build the topology");
    if let Err(e) = top.verify() {
        top.shutdown();
        panic!("the symmetric topology did not verify: {e}");
    }
    let private = wait_for_observations(&top.layout, IP_CLI_B, Duration::from_secs(25)).is_some();
    println!("CONTROL_WITHOUT_SNAT private_source={private}");
    let translated = wait_for_observations(&top.layout, IP_EXT_B, Duration::from_secs(3)).is_some();
    println!("CONTROL_WITHOUT_SNAT translated_source={translated}");
    top.shutdown();
    assert!(
        private,
        "without SNAT the external source should be the private address"
    );
    assert!(
        !translated,
        "without SNAT the external source should not be the external address"
    );
    Ok(())
}

#[test]
fn negative_control_without_dnat_does_not_deliver_foreign_origin() -> Result<()> {
    if !has_privilege() {
        eprintln!("SYMMETRIC_NAT SKIPPED: without CAP_NET_ADMIN");
        return Ok(());
    }
    let mut top =
        Topology::build_with_control("without_dnat", "without_dnat").expect("build the topology");
    if let Err(e) = top.verify() {
        top.shutdown();
        panic!("the symmetric topology did not verify: {e}");
    }
    let mapped = wait_for_observations(&top.layout, IP_EXT_B, Duration::from_secs(25))
        .expect("NAT B did not translate client B outward");
    std::fs::write(top.layout.file("target"), mapped.to_string())?;
    let result = wait_for_file(&top.layout.file("result_cli_a"), Duration::from_secs(40))?;
    println!("CONTROL_WITHOUT_DNAT {result}");
    let ok = result.contains("ok=true");
    let no_b = std::fs::read_to_string(top.layout.file("cli_b_obs.txt")).unwrap_or_default();
    println!(
        "CONTROL_WITHOUT_DNAT RECEIVED_BY_B has_punch={}",
        no_b.contains("PUNCH-PAYLOAD")
    );
    top.shutdown();
    assert!(
        !ok,
        "without DNAT the packet should not reach the internal client"
    );
    assert!(
        !no_b.contains("PUNCH-PAYLOAD"),
        "without DNAT the internal client should not receive the packet"
    );
    Ok(())
}

#[test]
fn negative_control_without_forwarding_does_not_deliver() -> Result<()> {
    if !has_privilege() {
        eprintln!("SYMMETRIC_NAT SKIPPED: without CAP_NET_ADMIN");
        return Ok(());
    }
    let mut top = Topology::build("without_fwd").expect("build the topology");
    if let Err(e) = top.verify() {
        top.shutdown();
        panic!("the symmetric topology did not verify: {e}");
    }
    let mapped = wait_for_observations(&top.layout, IP_EXT_B, Duration::from_secs(20))
        .expect("NAT B did not translate client B outward");
    let disabled = top.ns_ok("nat_b", &["sysctl", "-w", "net.ipv4.ip_forward=0"]);
    println!("CONTROL_IP_FORWARD_OFF {disabled}");
    std::fs::write(top.layout.file("target"), mapped.to_string())?;
    let result = wait_for_file(&top.layout.file("result_cli_a"), Duration::from_secs(30))?;
    println!("CONTROL_WITHOUT_FORWARD {result}");
    let ok = result.contains("ok=true");
    top.shutdown();
    assert!(disabled, "NAT B did not accept disabling forwarding");
    assert!(!ok, "without forwarding the packet should not arrive");
    Ok(())
}

#[test]
fn negative_control_wrong_endpoint_does_not_arrive() -> Result<()> {
    if !has_privilege() {
        eprintln!("SYMMETRIC_NAT SKIPPED: without CAP_NET_ADMIN");
        return Ok(());
    }
    let mut top = Topology::build("endpoint_wrong").expect("build the topology");
    if let Err(e) = top.verify() {
        top.shutdown();
        panic!("the symmetric topology did not verify: {e}");
    }
    std::fs::write(top.layout.file("target"), format!("{IP_EXT_B}:45999"))?;
    let result = wait_for_file(&top.layout.file("result_cli_a"), Duration::from_secs(30))?;
    println!("CONTROL_WRONG_ENDPOINT {result}");
    let ok = result.contains("ok=true");
    top.shutdown();
    assert!(
        !ok,
        "an endpoint other than the mapped one should not answer"
    );
    Ok(())
}
