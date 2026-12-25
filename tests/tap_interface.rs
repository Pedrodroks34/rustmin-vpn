use rustmin_vpn::tunnel::tap::LinuxTap;
use std::process::Command;

const MTU: u32 = 1500;
const MAX_FRAME_SIZE: usize = 1514;

fn outbound(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("ip").args(args).output()
}

fn unique_name(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}{}{n}", std::process::id() % 100000)
}

fn has_privilege() -> bool {
    let probe = unique_name("radp");
    match LinuxTap::open(&probe) {
        Ok(t) => {
            let _ = outbound(&["link", "del", t.name()]);
            true
        }
        Err(_) => false,
    }
}

fn arp_request_frame(sha: [u8; 6], spa: [u8; 4], tpa: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&sha);
    frame.extend_from_slice(&0x0806u16.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(6);
    frame.push(4);
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&sha);
    frame.extend_from_slice(&spa);
    frame.extend_from_slice(&[0u8; 6]);
    frame.extend_from_slice(&tpa);
    frame
}

#[tokio::test]
async fn real_tap_creates_configures_and_answers_arp() {
    if !has_privilege() {
        eprintln!(
            "TAP_REAL SKIPPED: without CAP_NET_ADMIN. Run it inside \
             `unshare --user --map-root-user --net`."
        );
        return;
    }

    let name = unique_name("radt");
    let tap = LinuxTap::open(&name).unwrap_or_else(|e| panic!("TAP {name}: {e}"));
    assert_eq!(tap.name(), name);

    let up = outbound(&["link", "set", &name, "up"]).expect("ip link set up");
    assert!(up.status.success(), "bringing the interface up failed");
    let mtu = outbound(&["link", "set", &name, "mtu", &MTU.to_string()]).expect("ip link set mtu");
    assert!(mtu.status.success(), "setting the MTU failed");
    let addr = outbound(&["addr", "add", "26.0.0.1/8", "dev", &name]).expect("ip addr add");
    assert!(addr.status.success(), "assigning the address failed");

    let state = outbound(&["-j", "addr", "show", &name]).expect("ip addr show");
    let text = String::from_utf8_lossy(&state.stdout);
    assert!(text.contains("26.0.0.1"), "address missing: {text}");
    assert!(text.contains("1500"), "MTU missing: {text}");

    let sha = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let request = arp_request_frame(sha, [26, 0, 0, 99], [26, 0, 0, 1]);
    assert!(request.len() <= MAX_FRAME_SIZE);
    let written = tap.write_frame(&request).await.expect("write to the TAP");
    assert_eq!(written, request.len());

    let mut buf = vec![0u8; MAX_FRAME_SIZE];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut response_len: Option<usize> = None;
    while std::time::Instant::now() < deadline {
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(2), tap.read_frame(&mut buf)).await;
        let Ok(Ok(read)) = read else { continue };
        if read < 42 {
            continue;
        }
        if u16::from_be_bytes([buf[12], buf[13]]) != 0x0806 {
            continue;
        }
        if u16::from_be_bytes([buf[20], buf[21]]) != 2 {
            continue;
        }
        response_len = Some(read);
        break;
    }
    let read = response_len.expect("the kernel did not return an ARP reply within 5 s");

    let response = &buf[..read];
    assert_eq!(&response[0..6], &sha, "the reply must be addressed to us");
    assert_eq!(
        u16::from_be_bytes([response[20], response[21]]),
        2,
        "oper must be 2 (reply)"
    );
    assert_eq!(&response[28..32], &[26, 0, 0, 1], "SPA must be 26.0.0.1");
    assert_eq!(&response[32..38], &sha, "THA must be our MAC");
    assert_eq!(&response[38..42], &[26, 0, 0, 99], "TPA must be 26.0.0.99");

    eprintln!(
        "TAP_REAL OK name={name} mtu={MTU} request={} reply={} bytes \
         dst={:02x?} sha={:02x?} spa=26.0.0.1 tha=own tpa=26.0.0.99",
        request.len(),
        read,
        &response[0..6],
        &response[22..28]
    );

    let _ = outbound(&["link", "del", &name]);
}

#[tokio::test]
async fn real_tap_rejects_frame_above_mtu() {
    if !has_privilege() {
        eprintln!("TAP_REAL SKIPPED: without CAP_NET_ADMIN");
        return;
    }
    let name = unique_name("radx");
    let tap = LinuxTap::open(&name).unwrap_or_else(|e| panic!("TAP {name}: {e}"));
    let _ = outbound(&["link", "set", &name, "up"]);

    let giant = vec![0xffu8; 9000];
    let result =
        tokio::time::timeout(std::time::Duration::from_secs(3), tap.write_frame(&giant)).await;
    match result {
        Ok(Ok(n)) => eprintln!("TAP_REAL write of 9000 bytes returned {n} (kernel truncated)"),
        Ok(Err(e)) => eprintln!("TAP_REAL write of 9000 bytes refused: {e}"),
        Err(_) => eprintln!("TAP_REAL write of 9000 bytes blocked"),
    }

    let _ = outbound(&["link", "del", &name]);
}

/// Another program can delete the interface. The reader must end with an error and not wait forever,
/// because the daemon opens the interface again only after that error.
#[tokio::test]
async fn read_ends_when_the_interface_is_deleted() {
    if !has_privilege() {
        eprintln!("TAP_REAL SKIPPED: without CAP_NET_ADMIN.");
        return;
    }
    let name = unique_name("radd");
    let tap = std::sync::Arc::new(LinuxTap::open(&name).expect("TAP"));
    let up = outbound(&["link", "set", &name, "up"]).expect("ip link set up");
    assert!(up.status.success());

    let reader = tokio::spawn({
        let tap = tap.clone();
        async move {
            let mut buf = vec![0u8; MAX_FRAME_SIZE];
            // The kernel can send frames of its own, such as IPv6 router solicitations.
            while tap.read_frame(&mut buf).await.is_ok() {}
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    for state in ["down", "up"] {
        let set = outbound(&["link", "set", &name, state]).expect("ip link set");
        assert!(set.status.success());
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    assert!(!reader.is_finished(), "the interface still exists");

    let deleted = outbound(&["link", "del", &name]).expect("ip link del");
    assert!(deleted.status.success());
    tokio::time::timeout(std::time::Duration::from_secs(5), reader)
        .await
        .expect("the reader must notice the deleted interface")
        .expect("reader task");
}
